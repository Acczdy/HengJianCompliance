/* Reports page: overall assessment reports built from records + customizable report templates */
(function () {
  const RS = App.state.reports;

  /* ---------------- helpers ---------------- */
  function todayStr() {
    const d = new Date();
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
  }

  function stdLabel(s) {
    return standardOptionLabel(s);
  }

  function reportQuery() {
    const params = [];
    if (RS.projectId) params.push('project_id=' + encodeURIComponent(RS.projectId));
    return params.join('&');
  }

  async function loadTemplates() {
    const data = await api('/api/report-templates');
    RS.templates = data.templates || [];
    RS.templatesPage = 1;
    if (!RS.templateId || !RS.templates.some(t => t.id === RS.templateId)) {
      const levelTpl = defaultTemplateForStandard(RS.standardId);
      if (levelTpl && RS.templates.some(t => t.id === levelTpl)) RS.templateId = levelTpl;
      else RS.templateId = RS.templates.some(t => t.id === 'builtin-report-standard')
        ? 'builtin-report-standard'
        : ((RS.templates[0] && RS.templates[0].id) || '');
    }
  }

  async function loadReports() {
    const q = reportQuery();
    const data = await api('/api/reports' + (q ? '?' + q : ''));
    RS.reports = data.reports || [];
    RS.reportsPage = 1;
  }

  function findReport(id) {
    return (RS.reports || []).find(r => r.id === id) || null;
  }

  function projectName(id) {
    const p = (App.state.projects || []).find(x => x.id === id);
    return p ? p.name : '';
  }

  /* ---------------- selects ---------------- */
  function populateProjects() {
    const sel = document.getElementById('rp-project');
    if (!sel) return;
    const projects = App.state.projects || [];
    if (RS.projectId && !projects.some(p => p.id === RS.projectId)) RS.projectId = '';
    sel.innerHTML = `<option value="">不使用项目（按标准汇总）</option>` + projects.map(p =>
      `<option value="${esc(p.id)}">${esc(p.name)}${p.standard_name ? '（' + esc(p.standard_name) + '）' : ''}</option>`
    ).join('');
    sel.value = RS.projectId || '';
  }

  function populateStandards() {
    const sel = document.getElementById('rp-standard');
    if (!sel) return;
    const standards = App.state.standards || [];
    let extra = '';
    if (RS.projectId) {
      const p = (App.state.projects || []).find(x => x.id === RS.projectId);
      RS.standardId = (p && p.standard_id) || '';
      if (RS.standardId && !standards.some(s => s.id === RS.standardId)) {
        extra = `<option value="${esc(RS.standardId)}">${esc((p && p.standard_name) || RS.standardId)}</option>`;
      }
    } else if (!RS.standardId || !standards.some(s => s.id === RS.standardId)) {
      RS.standardId = standards.length ? standards[0].id : '';
    }
    sel.innerHTML = `<option value="">请选择标准…</option>` + standards.map(s =>
      `<option value="${esc(s.id)}">${esc(stdLabel(s))}（${s.indicator_count || 0} 项）</option>`
    ).join('') + extra;
    sel.value = RS.standardId || '';
    sel.disabled = !!RS.projectId;
  }

  function defaultTemplateForStandard(standardId) {
    const map = {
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
    return map[standardId] || '';
  }

  function populateTemplates() {
    const sel = document.getElementById('rp-template');
    if (!sel) return;
    const templates = RS.templates || [];
    if (!RS.templateId || !templates.some(t => t.id === RS.templateId)) {
      const levelTpl = defaultTemplateForStandard(RS.standardId);
      if (levelTpl && templates.some(t => t.id === levelTpl)) RS.templateId = levelTpl;
      else RS.templateId = templates.some(t => t.id === 'builtin-report-standard')
        ? 'builtin-report-standard'
        : ((templates[0] && templates[0].id) || '');
    }
    sel.innerHTML = templates.length
      ? templates.map(t => `<option value="${esc(t.id)}">${t.builtin ? '【内置】' : ''}${esc(t.name || t.id)}</option>`).join('')
      : `<option value="">暂无报告模板</option>`;
    sel.value = RS.templateId || '';
  }

  /* ---------------- reports grid ---------------- */
  function reportCardHtml(r) {
    const rc = r.records_by_conclusion || {};
    const risk = r.risk_counts || {};
    const meta = [];
    meta.push(`<span>项目：${esc(r.project_name || '未关联项目')}</span>`);
    meta.push(`<span>标准：${esc(r.standard_name || '—')}</span>`);
    meta.push(`<span>模板：${esc(r.template_name || '—')}</span>`);
    const riskBadges = [
      risk['高'] ? `<span class="badge badge-red">高风险 ${risk['高']}</span>` : '',
      risk['中'] ? `<span class="badge badge-yellow">中风险 ${risk['中']}</span>` : '',
      risk['低'] ? `<span class="badge badge-green">低风险 ${risk['低']}</span>` : '',
    ].filter(Boolean).join('');
    return `<div class="report-card" data-id="${esc(r.id)}">
      <div class="report-card-head">
        <div style="min-width:0">
          <div class="report-title">${esc(r.title || '未命名报告')}</div>
          <div class="report-meta">${meta.join('')}</div>
        </div>
        <span class="hint" style="white-space:nowrap">更新 ${fmtDate(r.updated_at || r.created_at)}</span>
      </div>
      <div class="report-stats">
        <span>记录 <b>${r.record_count || 0}</b></span>
        <span class="report-counts">
          <span class="badge badge-green">符合 ${rc['符合'] || 0}</span>
          <span class="badge badge-yellow">部分符合 ${rc['部分符合'] || 0}</span>
          <span class="badge badge-red">不符合 ${rc['不符合'] || 0}</span>
          <span class="badge badge-gray">不适用 ${rc['不适用'] || 0}</span>
          ${riskBadges}
        </span>
      </div>
      <div class="report-actions">
        <button class="btn btn-primary btn-sm" data-act="view" data-id="${esc(r.id)}">查看</button>
        <button class="btn btn-sm" data-act="edit" data-id="${esc(r.id)}">编辑</button>
        <a class="btn btn-sm" href="/api/reports/${encodeURIComponent(r.id)}/export?format=md">导出 Markdown</a>
        <a class="btn btn-sm" href="/api/reports/${encodeURIComponent(r.id)}/export?format=docx">导出 Word</a>
        <button class="btn btn-sm" data-act="export-html" data-id="${esc(r.id)}">导出 HTML/打印</button>
        <span class="spacer"></span>
        <button class="btn btn-sm danger-text" data-act="del" data-id="${esc(r.id)}">删除</button>
      </div>
    </div>`;
  }

  function renderReports() {
    const el = document.getElementById('rp-reports');
    if (!el) return;
    const pagerEl = document.getElementById('rp-reports-pager');
    const list = RS.reports || [];
    const sub = document.getElementById('rp-reports-sub');
    if (sub) {
      const scope = RS.projectId ? `项目：${projectName(RS.projectId) || RS.projectId}` : '全部报告';
      sub.textContent = scope;
    }
    if (!list.length) {
      el.innerHTML = `<div class="report-empty" style="grid-column:1/-1">
        <h3>还没有生成报告</h3>
        <p>先在“测评记录”中生成逐项指标记录，再在上方选择项目或标准与报告模板，一键汇总为整体测评报告。</p>
      </div>`;
      if (pagerEl) pagerEl.innerHTML = '';
      return;
    }
    const info = pageMeta(list.length, RS.reportsPage, RS.reportsSize);
    RS.reportsPage = info.page;
    const pageList = pageSlice(list, info.page, info.size);
    el.innerHTML = pageList.map(reportCardHtml).join('');
    el.querySelectorAll('button[data-act]').forEach(btn => {
      const id = btn.dataset.id;
      const r = findReport(id);
      if (!r) return;
      btn.onclick = () => {
        const act = btn.dataset.act;
        if (act === 'view') openReportById(id);
        else if (act === 'edit') openReportEditById(id);
        else if (act === 'export-html') exportReportHtml(id);
        else if (act === 'del') deleteReport(r);
      };
    });
    if (pagerEl) {
      pagerEl.innerHTML = pagerHtml(info.page, info.pages, info.total, info.size);
      bindPager(pagerEl, {
        page: info.page,
        pages: info.pages,
        total: info.total,
        size: info.size,
        onChange: page => { RS.reportsPage = page; renderReports(); },
        onSize: size => { RS.reportsSize = size; RS.reportsPage = 1; renderReports(); },
      });
    }
  }

  async function refreshReports() {
    try { await loadReports(); }
    catch (err) {
      toast('加载报告失败：' + (err.message || err), 'error', 6000);
      RS.reports = RS.reports || [];
    }
    renderReports();
  }

  function exportReportHtml(id) {
    window.open(`/api/reports/${encodeURIComponent(id)}/export?format=html`, '_blank', 'noopener');
  }

  async function deleteReport(r) {
    const ok = await confirmDialog('删除报告', `确定删除报告“${r.title || r.id}”吗？此操作不可恢复。`, '删除');
    if (!ok) return;
    try {
      await api('/api/reports/' + encodeURIComponent(r.id), { method: 'DELETE' });
      toast('报告已删除', 'success');
      await refreshReports();
      App.refreshStatus();
    } catch (err) { toast(err.message || String(err), 'error'); }
  }

  /* ---------------- report preview ---------------- */
  async function openReportById(id) {
    try {
      const data = await api('/api/reports/' + encodeURIComponent(id));
      if (data.report) openReportModal(data.report);
      else toast('未找到报告', 'error');
    } catch (err) { toast(err.message || String(err), 'error', 6500); }
  }

  function openReportModal(report) {
    const r = report || {};
    const rc = r.records_by_conclusion || {};
    const risk = r.risk_counts || {};
    const meta = [
      `<span>项目：${esc(r.project_name || '未关联项目')}</span>`,
      `<span>标准：${esc(r.standard_name || '—')}</span>`,
      `<span>模板：${esc(r.template_name || '—')}</span>`,
      `<span>记录：${r.record_count || 0}</span>`,
      `<span>生成：${fmtDate(r.created_at)}</span>`,
      r.updated_at && r.updated_at !== r.created_at ? `<span>更新：${fmtDate(r.updated_at)}</span>` : '',
    ].filter(Boolean).join('');
    const html = r.content
      ? renderMarkdown(r.content)
      : '<p class="muted">（报告内容为空，可点击“编辑内容”补充）</p>';
    const exportMd = `/api/reports/${encodeURIComponent(r.id)}/export?format=md`;
    const exportDocx = `/api/reports/${encodeURIComponent(r.id)}/export?format=docx`;
    openModal({
      title: r.title || '测评报告',
      xl: true,
      html: `
        <div class="report-meta" style="margin-bottom:10px">${meta}</div>
        <div class="report-preview"><div class="md">${html}</div></div>`,
      footer: `
        <button class="btn btn-sm" id="rr-edit">编辑内容</button>
        <a class="btn btn-sm" href="${exportMd}">导出 Markdown</a>
        <a class="btn btn-sm" id="rr-docx" href="${exportDocx}">导出 Word</a>
        <button class="btn btn-sm" id="rr-html">导出 HTML/打印</button>
        <span class="spacer"></span>
        <button class="btn btn-primary" id="rr-close">关闭</button>`,
      onMount(root) {
        $('#rr-close', root).onclick = () => closeModal();
        $('#rr-html', root).onclick = () => exportReportHtml(r.id);
        $('#rr-edit', root).onclick = () => openReportEditModal(r);
      },
    });
  }

  App.openReportModal = openReportModal;

  async function openReportEditById(id) {
    try {
      const data = await api('/api/reports/' + encodeURIComponent(id));
      if (data.report) openReportEditModal(data.report);
      else toast('未找到报告', 'error');
    } catch (err) { toast(err.message || String(err), 'error', 6500); }
  }

  function openReportEditModal(report) {
    if (!report) return;
    openModal({
      title: '编辑报告内容',
      xl: true,
      html: `
        <div class="field"><label>报告标题</label><input id="re-title" type="text" value="${esc(report.title || '')}" placeholder="报告标题" /></div>
        <div class="field"><label>报告内容（Markdown）</label><textarea id="re-content" class="template-editor" rows="24" spellcheck="false">${esc(report.content || '')}</textarea></div>
        <div id="re-error"></div>`,
      footer: `<button class="btn" id="re-cancel">取消</button><button class="btn btn-primary" id="re-save">保存修改</button>`,
      onMount(root) {
        $('#re-cancel', root).onclick = () => closeModal();
        $('#re-save', root).onclick = async () => {
          const title = $('#re-title', root).value.trim();
          const content = $('#re-content', root).value;
          const errBox = $('#re-error', root);
          if (errBox) errBox.innerHTML = '';
          if (!title) { toast('报告标题不能为空', 'error'); return; }
          const btn = $('#re-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            const data = await api('/api/reports/' + encodeURIComponent(report.id), { method: 'PUT', body: { title, content } });
            const updated = data.report || Object.assign({}, report, { title, content });
            closeModal();
            toast('报告已更新', 'success');
            await refreshReports();
            openReportModal(updated);
          } catch (err) {
            btn.disabled = false; btn.textContent = '保存修改';
            if (errBox) errBox.innerHTML = `<div class="notice err" style="margin-top:8px">${esc(err.message || String(err))}</div>`;
            toast(err.message || String(err), 'error', 6500);
          }
        };
      },
    });
  }

  /* ---------------- templates grid ---------------- */
  function renderTemplates() {
    const el = document.getElementById('rp-templates');
    if (!el) return;
    const pagerEl = document.getElementById('rp-templates-pager');
    const list = RS.templates || [];
    if (!list.length) {
      el.innerHTML = `<div class="report-empty" style="grid-column:1/-1">
        <h3>暂无报告模板</h3>
        <p>点击右上角“新建报告模板”，使用 Markdown 与 Go text/template 语法创建自己的整体报告模板。</p>
      </div>`;
      if (pagerEl) pagerEl.innerHTML = '';
      return;
    }
    const info = pageMeta(list.length, RS.templatesPage, RS.templatesSize);
    RS.templatesPage = info.page;
    const pageList = pageSlice(list, info.page, info.size);
    el.innerHTML = pageList.map(t => `<div class="template-card" data-id="${esc(t.id)}">
      <div class="template-card-head">
        <strong class="template-name">${esc(t.name || t.id)}</strong>
        ${t.builtin ? '<span class="badge badge-blue">内置</span>' : '<span class="badge badge-gray">自定义</span>'}
      </div>
      <div class="template-desc">${esc(t.description || '暂无说明')}</div>
      <div class="report-meta"><span>ID：${esc(t.id)}</span><span>更新 ${fmtDate(t.updated_at || t.created_at)}</span></div>
      <div class="template-actions" data-perm="templates_manage">
        <button class="btn btn-sm btn-primary" data-act="edit" data-id="${esc(t.id)}">编辑</button>
        <button class="btn btn-sm" data-act="copy" data-id="${esc(t.id)}">复制</button>
        <span class="spacer"></span>
        ${t.builtin
          ? '<span class="hint">内置模板不可删除</span>'
          : `<button class="btn btn-sm danger-text" data-act="del" data-id="${esc(t.id)}">删除</button>`}
      </div>
    </div>`).join('');
    el.querySelectorAll('button[data-act]').forEach(btn => {
      const t = (RS.templates || []).find(x => x.id === btn.dataset.id);
      if (!t) return;
      btn.onclick = () => {
        const act = btn.dataset.act;
        if (act === 'edit') openTemplateModal(t, false);
        else if (act === 'copy') openTemplateModal(t, true);
        else if (act === 'del') deleteTemplate(t);
      };
    });
    if (pagerEl) {
      pagerEl.innerHTML = pagerHtml(info.page, info.pages, info.total, info.size);
      bindPager(pagerEl, {
        page: info.page,
        pages: info.pages,
        total: info.total,
        size: info.size,
        onChange: page => { RS.templatesPage = page; renderTemplates(); },
        onSize: size => { RS.templatesSize = size; RS.templatesPage = 1; renderTemplates(); },
      });
    }
  }

  async function reloadTemplatesAndUI() {
    try { await loadTemplates(); }
    catch (err) { toast('加载报告模板失败：' + (err.message || err), 'error', 6000); }
    populateTemplates();
    renderTemplates();
  }

  async function deleteTemplate(t) {
    const ok = await confirmDialog('删除报告模板', `确定删除模板“${t.name || t.id}”吗？已生成的报告不受影响。`, '删除');
    if (!ok) return;
    try {
      await api('/api/report-templates/' + encodeURIComponent(t.id), { method: 'DELETE' });
      toast('模板已删除', 'success');
      await reloadTemplatesAndUI();
      await refreshReports();
    } catch (err) { toast(err.message || String(err), 'error', 6500); }
  }

  /* ---------------- template modal ---------------- */
  function varChip(text, insert) {
    return `<span class="var-chip" data-insert="${esc(insert || text)}">${esc(text)}</span>`;
  }

  function templateHelpHtml() {
    const basic = ['.Title', '.ProjectName', '.ProjectDescription', '.StandardName', '.TemplateName', '.ReportDate', '.GeneratedAt']
      .map(x => varChip(`{{${x}}}`)).join(' ');
    const stats = ['.Total', '.Evaluated', '.Coverage', '.Conform', '.Partial', '.NonConform', '.NotApplicable', '.HighRisk', '.MediumRisk', '.LowRisk']
      .map(x => varChip(`{{.Stats${x}}}`)).join(' ');
    const blocks = ['.SummaryTable', '.ConclusionStatsTable', '.RiskTable', '.RecordsOverviewTable', '.MaterialsTable']
      .map(x => varChip(`{{${x}}}`)).join(' ');
    const narrative = ['.ExecutiveSummary', '.KeyFindings', '.GapSummary', '.RecommendationSummary', '.EvidenceAppendix']
      .map(x => varChip(`{{${x}}}`)).join(' ');
    const recordFields = ['.Clause', '.IndicatorTitle', '.Requirement', '.Conclusion', '.RiskLevel', '.Analysis', '.RecordText', '.GapsText', '.RecommendationsText']
      .map(x => varChip(`{{${x}}}`)).join(' ');
    const evidenceFields = ['.Clause', '.IndicatorTitle', '.Source', '.Location', '.Quote', '.Supports']
      .map(x => varChip(`{{${x}}}`)).join(' ');
    const materialFields = ['.Name', '.Filename', '.Type', '.Source', '.Chars', '.ChunkCount']
      .map(x => varChip(`{{${x}}}`)).join(' ');
    const materialLoop = varChip('{{range .Materials}}…{{end}}', '{{range .Materials}}{{.Name}} {{.Type}} {{.Chars}} {{.ChunkCount}} {{.Source}}{{end}}');
    const recordLoop = varChip('{{range .Records}}…{{end}}', '{{range .Records}}{{.Clause}} {{.IndicatorTitle}} {{.Requirement}} {{.Conclusion}} {{.RiskLevel}} {{.Analysis}} {{.RecordText}} {{.GapsText}} {{.RecommendationsText}}{{end}}');
    const evidenceLoop = varChip('{{range .Evidence}}…{{end}}', '{{range .Evidence}}{{.Clause}} {{.IndicatorTitle}} {{.Source}} {{.Location}} {{.Quote}} {{.Supports}}{{end}}');
    const gapLoop = varChip('{{range .AllGaps}}…{{end}}', '{{range .AllGaps}}{{.}}{{end}}');
    const recLoop = varChip('{{range .AllRecommendations}}…{{end}}', '{{range .AllRecommendations}}{{.}}{{end}}');
    return `
      <div><strong>基础信息（点击可插入）：</strong>${basic}</div>
      <div><strong>统计字段（.Stats）：</strong>${stats}</div>
      <div><strong>自动生成块：</strong>${blocks}</div>
      <div><strong>文字摘要：</strong>${narrative}</div>
      <div><strong>记录循环 ${recordLoop}：</strong>${recordFields}</div>
      <div><strong>证据循环 ${evidenceLoop}：</strong>${evidenceFields}</div>
      <div><strong>材料循环 ${materialLoop}：</strong>${materialFields}</div>
      <div><strong>差距 / 建议：</strong>${gapLoop} ${recLoop}</div>
      <div><strong>可用函数：</strong><code>join</code> <code>default</code> <code>add</code> <code>sub</code> <code>pct</code> <code>lower</code> <code>upper</code> <code>indent</code></div>
      <div class="hint">模板内容为 Go text/template 语法 + Markdown；保存时后端会校验语法，出错时会提示具体位置。</div>`;
  }

  function openTemplateModal(existing, asCopy) {
    const editing = !!existing && !asCopy;
    const t = existing ? Object.assign({}, existing) : { name: '', description: '', content: '' };
    if (asCopy) t.name = (t.name || '模板') + ' 副本';
    if (!existing && !t.content) {
      t.content = '# {{.Title}}\n\n- 项目：{{.ProjectName}}\n- 标准：{{.StandardName}}\n- 报告日期：{{.ReportDate}}\n\n{{.ExecutiveSummary}}\n\n{{.SummaryTable}}\n\n{{.ConclusionStatsTable}}\n\n{{.RecordsOverviewTable}}\n';
    }
    openModal({
      title: editing ? '编辑报告模板' : (asCopy ? '复制报告模板' : '新建报告模板'),
      xl: true,
      html: `
        ${editing && t.builtin ? '<div class="notice" style="margin-bottom:10px">该模板为内置模板：可以编辑并保存覆盖，但不能删除。如需保留原版，可先复制一份。</div>' : ''}
        <div class="form-grid">
          <div class="field"><label>模板名称 <span class="req">*</span></label><input id="tp-name" type="text" value="${esc(t.name || '')}" placeholder="例如：等保测评报告模板" /></div>
          <div class="field"><label>模板说明</label><input id="tp-desc" type="text" value="${esc(t.description || '')}" placeholder="可选，说明模板用途与结构" /></div>
          <div class="field full"><label>模板内容（Go text/template + Markdown）</label><textarea id="tp-content" class="template-editor" rows="22" spellcheck="false">${esc(t.content || '')}</textarea></div>
        </div>
        <div id="tp-error"></div>
        <details open style="margin-top:10px">
          <summary class="hint" style="cursor:pointer">变量说明（点击变量可插入到光标位置）</summary>
          <div class="template-help">${templateHelpHtml()}</div>
        </details>`,
      footer: `<button class="btn" id="tp-cancel">取消</button><button class="btn btn-primary" id="tp-save">${editing ? '保存修改' : (asCopy ? '创建副本' : '创建模板')}</button>`,
      onMount(root) {
        $('#tp-cancel', root).onclick = () => closeModal();
        root.querySelectorAll('.var-chip').forEach(chip => {
          chip.onclick = () => {
            const ta = $('#tp-content', root);
            if (!ta) return;
            const ins = chip.dataset.insert || chip.textContent || '';
            const start = ta.selectionStart != null ? ta.selectionStart : ta.value.length;
            const end = ta.selectionEnd != null ? ta.selectionEnd : ta.value.length;
            ta.value = ta.value.slice(0, start) + ins + ta.value.slice(end);
            const pos = start + ins.length;
            ta.focus();
            try { ta.setSelectionRange(pos, pos); } catch (e) { /* ignore */ }
          };
        });
        $('#tp-save', root).onclick = async () => {
          const name = $('#tp-name', root).value.trim();
          const description = $('#tp-desc', root).value.trim();
          const content = $('#tp-content', root).value;
          const errBox = $('#tp-error', root);
          if (errBox) errBox.innerHTML = '';
          if (!name) { toast('模板名称不能为空', 'error'); return; }
          if (!content.trim()) { toast('模板内容不能为空', 'error'); return; }
          const btn = $('#tp-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            if (editing) {
              await api('/api/report-templates/' + encodeURIComponent(existing.id), { method: 'PUT', body: { name, description, content } });
            } else {
              await api('/api/report-templates', { method: 'POST', body: { name, description, content } });
            }
            closeModal();
            toast(editing ? '模板已更新' : (asCopy ? '模板副本已创建' : '模板已创建'), 'success');
            await reloadTemplatesAndUI();
            await refreshReports();
          } catch (err) {
            btn.disabled = false;
            btn.textContent = editing ? '保存修改' : (asCopy ? '创建副本' : '创建模板');
            if (errBox) errBox.innerHTML = `<div class="notice err" style="margin-top:8px">${esc(err.message || String(err))}</div>`;
            toast(err.message || String(err), 'error', 6500);
          }
        };
      },
    });
  }

  /* ---------------- page generation ---------------- */
  async function generateReport() {
    const btn = document.getElementById('rp-generate');
    if (btn && btn.disabled) return;
    const stdSel = document.getElementById('rp-standard');
    const tplSel = document.getElementById('rp-template');
    const titleEl = document.getElementById('rp-title');
    const dateEl = document.getElementById('rp-date');
    const errBox = document.getElementById('rp-gen-error');
    if (errBox) errBox.innerHTML = '';

    const projectId = RS.projectId || '';
    if (!projectId) RS.standardId = (stdSel && stdSel.value) || '';
    const standardId = projectId ? (RS.standardId || '') : (RS.standardId || '');
    if (!projectId && !standardId) { toast('请选择测评项目或测评标准', 'info'); return; }
    const templateId = (tplSel && tplSel.value) || RS.templateId || '';
    const body = {
      project_id: projectId || undefined,
      standard_id: standardId || undefined,
      template_id: templateId || undefined,
      title: (titleEl && titleEl.value.trim()) || undefined,
      report_date: (dateEl && dateEl.value) || undefined,
    };
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>生成中…'; }
    try {
      const data = await api('/api/reports/generate', { method: 'POST', body });
      if (titleEl) titleEl.value = '';
      toast('整体报告已生成', 'success');
      await refreshReports();
      App.refreshStatus();
      if (data.report) openReportModal(data.report);
    } catch (err) {
      if (errBox) errBox.innerHTML = `<div class="notice err" style="margin-top:10px">${esc(err.message || String(err))}</div>`;
      toast(err.message || String(err), 'error', 6500);
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '生成整体报告'; }
    }
  }

  async function applyProject(pid) {
    RS.projectId = pid || '';
    if (RS.projectId) {
      const p = (App.state.projects || []).find(x => x.id === RS.projectId);
      if (!p) RS.projectId = '';
      else RS.standardId = p.standard_id || '';
    }
    populateStandards();
    const levelTpl = defaultTemplateForStandard(RS.standardId);
    if (levelTpl && (RS.templates || []).some(t => t.id === levelTpl)) {
      RS.templateId = levelTpl;
      populateTemplates();
    }
    await refreshReports();
  }

  function normalizeState() {
    const projects = App.state.projects || [];
    const standards = App.state.standards || [];
    if (RS.projectId) {
      const p = projects.find(x => x.id === RS.projectId);
      if (!p) RS.projectId = '';
      else RS.standardId = p.standard_id || '';
    }
    if (!RS.projectId) {
      if (!RS.standardId || !standards.some(s => s.id === RS.standardId)) {
        RS.standardId = standards.length ? standards[0].id : '';
      }
    }
  }

  function bindPageControls(view) {
    const projSel = $('#rp-project', view);
    if (projSel) projSel.onchange = async () => { await applyProject(projSel.value); };
    const stdSel = $('#rp-standard', view);
    if (stdSel) stdSel.onchange = () => {
      if (RS.projectId) { stdSel.value = RS.standardId; return; }
      RS.standardId = stdSel.value;
      const levelTpl = defaultTemplateForStandard(RS.standardId);
      if (levelTpl && (RS.templates || []).some(t => t.id === levelTpl)) {
        RS.templateId = levelTpl;
        populateTemplates();
      }
    };
    const tplSel = $('#rp-template', view);
    if (tplSel) tplSel.onchange = () => { RS.templateId = tplSel.value; };
    const genBtn = $('#rp-generate', view);
    if (genBtn) genBtn.onclick = generateReport;
    const refreshBtn = $('#rp-refresh', view);
    if (refreshBtn) refreshBtn.onclick = async () => {
      await loadAll();
      toast('报告数据已刷新', 'info', 1600);
    };
    const newTplBtn = $('#rp-new-template', view);
    if (newTplBtn) newTplBtn.onclick = () => openTemplateModal(null, false);
  }

  async function loadAll() {
    await Promise.all([
      api('/api/projects').then(d => { App.state.projects = d.projects || []; }).catch(err => { console.error(err); }),
      api('/api/standards').then(d => { App.state.standards = d.standards || []; }).catch(err => { console.error(err); }),
    ]);
    try { await loadTemplates(); }
    catch (err) { toast('加载报告模板失败：' + (err.message || err), 'error', 6000); }
    normalizeState();
    populateProjects();
    populateStandards();
    populateTemplates();
    renderTemplates();
    await refreshReports();
  }

  App.openReportsForProject = function (projectId, standardId) {
    RS.projectId = projectId || '';
    RS.standardId = standardId || '';
    if (location.hash === '#/reports') App.route();
    else location.hash = '#/reports';
  };

  App.pages.reports = async function (view) {
    view.innerHTML = `
      <div class="reports-page">
        <div class="page-head">
          <div>
            <h2>测评报告</h2>

          </div>
          <div class="page-actions">
            <button class="btn" id="rp-new-template" data-perm="templates_manage">新建报告模板</button>
            <button class="btn" id="rp-refresh">刷新</button>
          </div>
        </div>

        <div class="card report-toolbar-card">
          <div class="card-head">
            <div>
              <div class="card-title">生成报告</div>
              <div class="card-sub">按项目或标准汇总测评记录，并选择报告模板</div>
            </div>
          </div>
          <div class="card-body">
            <div class="report-form-grid">
              <div class="field"><label>测评项目</label><select id="rp-project"></select></div>
              <div class="field"><label>测评标准</label><select id="rp-standard"></select></div>
              <div class="field"><label>报告模板</label><select id="rp-template"></select></div>
              <div class="field"><label>报告标题</label><input id="rp-title" type="text" placeholder="留空则自动生成" /></div>
              <div class="field"><label>报告日期</label><input id="rp-date" type="date" /></div>
              <button class="btn btn-primary" id="rp-generate">生成整体报告</button>
              <div class="full hint">报告由已生成的测评记录汇总，模板可通过上方“新建报告模板”或下方模板管理自定义；不选择项目时按所选标准汇总。</div>
            </div>
            <div id="rp-gen-error"></div>
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <div class="card-title">已生成报告</div>
              <div class="card-sub" id="rp-reports-sub">正在加载…</div>
            </div>
            <button class="btn btn-sm" id="rp-refresh-list">刷新列表</button>
          </div>
          <div class="card-body">
            <div class="report-grid" id="rp-reports"></div>
            <div id="rp-reports-pager"></div>
          </div>
        </div>

        <div class="card">
          <div class="card-head">
            <div>
              <div class="card-title">报告模板</div>
              <div class="card-sub">内置模板（完整版 / 等保版 / 简洁版）可编辑但不可删除；可复制后自定义新模板</div>
            </div>
          </div>
          <div class="card-body">
            <div class="template-grid" id="rp-templates"></div>
            <div id="rp-templates-pager"></div>
          </div>
        </div>
      </div>`;

    const dateEl = $('#rp-date', view);
    if (dateEl && !dateEl.value) dateEl.value = todayStr();

    await loadAll();
    bindPageControls(view);
    const listRefresh = $('#rp-refresh-list', view);
    if (listRefresh) listRefresh.onclick = async () => { await refreshReports(); toast('报告列表已刷新', 'info', 1600); };
  };
})();
