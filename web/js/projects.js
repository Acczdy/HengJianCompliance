/* Projects page: group standards, materials and assessment records by project */
(function () {
  let uploadingProjectId = null;
  const PGS = { page: 1, size: 20 };
  let projectMeta = { currentUser: '', isAdmin: false };

  async function loadRefs() {
    const tasks = [];
    if (!App.state.standards.length) tasks.push(api('/api/standards').then(d => { App.state.standards = d.standards || []; }));
    if (!App.state.evidence.length) tasks.push(api('/api/evidence').then(d => { App.state.evidence = d.documents || []; }));
    await Promise.all(tasks);
  }

  async function loadProjects() {
    const data = await api('/api/projects');
    App.state.projects = data.projects || [];
    projectMeta = { currentUser: data.current_user || '', isAdmin: !!data.is_admin };
    PGS.page = 1;
    renderProjects();
  }

  function canManageProject(p) {
    return projectMeta.isAdmin || (!!projectMeta.currentUser && p.owner_id === projectMeta.currentUser);
  }

  function stdLabel(s) {
    return standardOptionLabel(s);
  }

  function sensitiveLabel(p) {
    if (p.sensitive_sanitize === true) return '开启';
    if (p.sensitive_sanitize === false) return '关闭';
    return '继承';
  }

  function ruleMeta(r) {
    return {
      id: String(r.id != null ? r.id : (r.ID || '')),
      name: r.name || r.Name || r.ID || r.id || '',
      desc: r.description || r.Description || '',
      example: r.example || r.Example || '',
    };
  }

  function projectNextHint(p) {
    const text = [p.standard_id, p.standard_name, p.name].filter(Boolean).join(' ');
    const isDjbh = /djbh|22239|等保/i.test(text);
    const assets = Number(p.asset_count || 0);
    const docs = Number(p.evidence_count != null ? p.evidence_count : (p.doc_ids || []).length);
    const recs = Number(p.record_count || 0);
    if (!p.standard_id) return '下一步：绑定测评标准';
    if (isDjbh && assets === 0) return '下一步：导入服务器资产';
    if (isDjbh && assets > 0 && recs === 0) return '下一步：开展资产核查并生成记录';
    if (!isDjbh && docs === 0) return '下一步：上传制度与技术材料';
    if (recs === 0) return '下一步：生成测评记录';
    return '下一步：生成或查看整体报告';
  }

  function openWorkspace(p) {
    location.hash = '#/project?id=' + encodeURIComponent(p.id);
  }

  function renderProjects() {
    const el = document.getElementById('projects-grid');
    if (!el) return;
    const pagerEl = document.getElementById('projects-pager');
    const projects = App.state.projects || [];
    if (!projects.length) {
      el.innerHTML = `<div class="card" style="grid-column:1/-1"><div class="empty">
        <div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><path d="M8 12h8M8 16h5"/></svg></div>
        <h3>还没有测评项目</h3>
        <p>创建项目后，可以绑定一套测评标准与参考材料，在对话或测评记录页生成的测评记录都会自动归入该项目，方便按项目查看、继续生成和导出。</p>
        <button class="btn btn-primary" id="proj-empty-add">新建测评项目</button>
      </div></div>`;
      const b = document.getElementById('proj-empty-add');
      if (b) b.onclick = () => openProjectModal(null);
      if (pagerEl) pagerEl.innerHTML = '';
      return;
    }
    const info = pageMeta(projects.length, PGS.page, PGS.size);
    PGS.page = info.page;
    const pageProjects = pageSlice(projects, info.page, info.size);
    el.innerHTML = pageProjects.map(p => {
      const rc = p.records_by_conclusion || {};
      const std = p.standard_name || (App.state.standards.find(s => s.id === p.standard_id) || {}).name || '未绑定标准';
      const docCount = p.evidence_count != null ? p.evidence_count : (p.doc_ids || []).length;
      const sharedWith = p.shared_with || [];
      const isSharedToMe = projectMeta.currentUser && p.owner_id && p.owner_id !== projectMeta.currentUser && sharedWith.includes(projectMeta.currentUser);
      const ownerLabel = p.owner_id && p.owner_id !== projectMeta.currentUser ? `所有者 ${p.owner_id}` : '';
      const badges = [
        `<span class="badge badge-blue">${esc(std)}</span>`,
        isSharedToMe ? `<span class="badge badge-amber">共享给我</span>` : '',
        ownerLabel ? `<span class="badge badge-gray">${esc(ownerLabel)}</span>` : '',
        sharedWith.length ? `<span class="badge badge-gray">已共享 ${sharedWith.length} 人</span>` : '',
        `<span class="badge badge-gray">材料 ${docCount}</span>`,
        `<span class="badge badge-gray">资产 ${p.asset_count || 0}</span>`,
        `<span class="badge badge-gray">脱敏：${sensitiveLabel(p)}</span>`,
        `<span class="badge badge-gray">记录 ${p.record_count || 0}</span>`,
        p.session_count ? `<span class="badge badge-gray">会话 ${p.session_count}</span>` : '',
      ].join('');
      const canManage = canManageProject(p);
      return `<div class="card project-card" data-id="${esc(p.id)}">
        <div class="project-card-head">
          <div style="min-width:0">
            <div class="project-name">${esc(p.name)}</div>
            <div class="project-desc">${esc(p.description || '暂无项目说明')}</div>
          </div>
          <span class="hint" style="white-space:nowrap">更新 ${fmtDate(p.updated_at)}</span>
        </div>
        <div class="project-badges">${badges}</div>
        <div class="project-stats">
          <span><b class="success-text">${rc['符合'] || 0}</b> 符合</span>
          <span><b class="amber-text">${rc['部分符合'] || 0}</b> 部分符合</span>
          <span><b class="danger-text">${rc['不符合'] || 0}</b> 不符合</span>
          <span><b>${rc['不适用'] || 0}</b> 不适用</span>
        </div>
        <div class="project-next-hint">${esc(projectNextHint(p))}</div>
        <div class="project-actions">
          <button class="btn btn-primary btn-sm" data-act="workspace" data-id="${esc(p.id)}">进入工作台</button>
          <button class="btn btn-sm" data-act="chat" data-id="${esc(p.id)}">AI 助手</button>
          <span class="spacer"></span>
          <details class="project-more">
            <summary class="btn btn-sm">更多 ▾</summary>
            <div class="project-more-menu">
              <button class="btn btn-ghost btn-sm" data-act="upload" data-id="${esc(p.id)}">${uploadingProjectId === p.id ? '<span class="spinner"></span>上传中' : '上传材料'}</button>
              <button class="btn btn-ghost btn-sm" data-act="report" data-id="${esc(p.id)}">打开报告页</button>
              <button class="btn btn-ghost btn-sm" data-act="edit" data-id="${esc(p.id)}">编辑项目</button>
              ${canManage ? `<button class="btn btn-ghost btn-sm" data-act="share" data-id="${esc(p.id)}" data-perm="projects">共享项目</button>` : ''}
              ${canManage ? `<button class="btn btn-ghost btn-sm danger-text" data-act="del" data-id="${esc(p.id)}" data-perm="projects">删除项目</button>` : ''}
            </div>
          </details>
        </div>
      </div>`;
    }).join('');
    el.querySelectorAll('[data-act]').forEach(btn => {
      const id = btn.dataset.id;
      const p = (App.state.projects || []).find(x => x.id === id);
      if (!p) return;
      btn.onclick = () => {
        const more = btn.closest('details.project-more');
        if (btn.dataset.act === 'workspace') openWorkspace(p);
        else if (btn.dataset.act === 'chat') enterChat(p);
        else if (btn.dataset.act === 'report') openReports(p);
        else if (btn.dataset.act === 'upload') triggerUpload(p);
        else if (btn.dataset.act === 'edit') openProjectModal(p);
        else if (btn.dataset.act === 'share') openShareModal(p);
        else if (btn.dataset.act === 'del') deleteProject(p);
        if (more) more.open = false;
      };
    });
    if (pagerEl) {
      pagerEl.innerHTML = pagerHtml(info.page, info.pages, info.total, info.size);
      bindPager(pagerEl, {
        page: info.page,
        pages: info.pages,
        total: info.total,
        size: info.size,
        onChange: page => { PGS.page = page; renderProjects(); },
        onSize: size => { PGS.size = size; PGS.page = 1; renderProjects(); },
      });
    }
  }

  function enterAssess(p) {
    const AS = App.state.assess;
    AS.projectId = p.id;
    AS.standardId = p.standard_id || '';
    AS.docIds = (p.doc_ids || []).slice();
    AS.progress = { total: 0, done: 0, ok: 0, fail: 0, current: '', currentId: '' };
    AS.logs = [];
    location.hash = '#/assess';
  }

  function openReports(p) {
    if (App.openReportsForProject) {
      App.openReportsForProject(p.id, p.standard_id || '');
      return;
    }
    App.state.reports.projectId = p.id;
    App.state.reports.standardId = p.standard_id || '';
    location.hash = '#/reports';
  }

  async function enterChat(p) {
    if (!App.hasPerm('chat')) { toast('当前账号无 AI 对话权限', 'error'); return; }
    try {
      const data = await api('/api/sessions', { method: 'POST', body: { project_id: p.id, title: p.name + ' 测评' } });
      const C = App.state.chat;
      C.sessionId = data.session.id;
      C.session = null;
      C.messages = [];
      C.current = null;
      location.hash = '#/chat';
    } catch (err) { toast(err.message, 'error'); }
  }

  function triggerUpload(p) {
    if (uploadingProjectId) return;
    const input = document.getElementById('proj-upload-file');
    if (!input) return;
    input.dataset.projectId = p.id;
    input.value = '';
    input.click();
  }

  async function uploadProjectFiles(files, projectId) {
    if (!files || !files.length || !projectId) return;
    uploadingProjectId = projectId;
    renderProjects();
    const fd = new FormData();
    for (const f of files) fd.append('files', f);
    try {
      const data = await api('/api/projects/' + encodeURIComponent(projectId) + '/upload', { method: 'POST', body: fd });
      const n = (data.uploaded || []).length;
      if (n) toast(`已上传并归入项目：${n} 份材料`, 'success');
      if (data.errors && data.errors.length) {
        toast('部分文件失败：' + data.errors.map(e => `${e.filename}: ${e.error}`).join('；'), 'error', 8000);
      }
      try { const ev = await api('/api/evidence'); App.state.evidence = ev.documents || []; } catch (e) { /* ignore */ }
      uploadingProjectId = null;
      await loadProjects();
      App.refreshStatus();
    } catch (err) {
      uploadingProjectId = null;
      renderProjects();
      toast(err.message || String(err), 'error', 7000);
    }
  }

  async function deleteProject(p) {
    const ok = await confirmDialog('删除项目', `确定删除项目“${p.name}”吗？该项目下的测评记录也会一并删除，且不可恢复。`, '删除');
    if (!ok) return;
    try {
      await api('/api/projects/' + encodeURIComponent(p.id), { method: 'DELETE' });
      toast('项目已删除', 'success');
      await loadProjects();
      App.refreshStatus();
    } catch (err) { toast(err.message, 'error'); }
  }

  async function openShareModal(project) {
    let candidates = [];
    try {
      const data = await api('/api/projects/share-candidates');
      candidates = data.users || [];
    } catch (err) {
      toast(err.message || '读取用户列表失败', 'error');
      return;
    }
    const selected = new Set(project.shared_with || []);
    const rows = candidates.length
      ? candidates.map(name => `<label class="checkbox share-user-row"><input type="checkbox" name="pj-share-user" value="${esc(name)}" ${selected.has(name) ? 'checked' : ''}/> <span>${esc(name)}</span></label>`).join('')
      : `<div class="hint">暂无可共享的其他启用账号，请先在“用户管理”中创建普通用户。</div>`;
    openModal({
      title: `共享项目 · ${project.name}`,
      html: `
        <div class="notice" style="margin-bottom:12px">共享后，被选中的用户可以在其账号下看到该项目，并协作使用项目内的材料、资产、测评记录、报告与对话；项目删除和共享成员管理仍仅项目所有者或管理员可操作。</div>
        <div class="field"><label>选择共享成员</label><div class="checkbox-grid share-user-grid" id="pj-share-users">${rows}</div></div>`,
      footer: `<button class="btn" id="pj-share-cancel">取消</button><button class="btn btn-primary" id="pj-share-save">保存共享设置</button>`,
      onMount(root) {
        $('#pj-share-cancel', root).onclick = () => closeModal();
        $('#pj-share-save', root).onclick = async () => {
          const usernames = Array.from(root.querySelectorAll('input[name=pj-share-user]:checked')).map(x => x.value);
          const btn = $('#pj-share-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            await api('/api/projects/' + encodeURIComponent(project.id) + '/share', { method: 'PUT', body: { usernames } });
            closeModal();
            toast('共享设置已保存', 'success');
            await loadProjects();
          } catch (err) {
            btn.disabled = false; btn.textContent = '保存共享设置';
            toast(err.message, 'error');
          }
        };
      },
    });
  }

  async function openProjectModal(existing, opts) {
    opts = opts || {};
    const [, rulesData] = await Promise.all([
      loadRefs(),
      api('/api/sensitive/rules').catch(() => ({ rules: [] })),
    ]);
    const rules = (rulesData.rules || []).map(ruleMeta).filter(r => r.id);
    const editing = !!existing;
    const p = existing || {
      name: opts.defaultName || '',
      description: '',
      standard_id: opts.standardId || '',
      doc_ids: [],
    };
    const stdOptions = [`<option value="">请选择测评标准…</option>`].concat((App.state.standards || []).map(s =>
      `<option value="${esc(s.id)}" ${s.id === p.standard_id ? 'selected' : ''}>${esc(stdLabel(s))}（${s.indicator_count || 0} 项）</option>`
    )).join('');
    const selectedDocs = new Set(p.doc_ids || []);
    const docsHtml = (App.state.evidence || []).length
      ? (App.state.evidence || []).map(d => `<label class="checkbox"><input type="checkbox" name="proj-doc" value="${esc(d.id)}" ${selectedDocs.has(d.id) ? 'checked' : ''}/> ${esc(d.name)} <span class="muted">(${d.chunk_count || 0} 片段)</span></label>`).join('')
      : `<div class="hint">材料库为空，可先创建项目后在项目页或对话中上传材料。</div>`;
    const sensMode = p.sensitive_sanitize === true ? 'on' : p.sensitive_sanitize === false ? 'off' : 'inherit';
    const selectedRules = new Set(p.sensitive_rule_ids || []);
    const rulesHtml = rules.length
      ? rules.map(r => `<label class="checkbox rule-item" title="${esc([r.desc, r.example ? '示例：' + r.example : ''].filter(Boolean).join('\n'))}"><input type="checkbox" name="pj-rule" value="${esc(r.id)}" ${selectedRules.has(r.id) ? 'checked' : ''}/> ${esc(r.name)}</label>`).join('')
      : `<div class="hint">暂无可配置的脱敏规则</div>`;
    openModal({
      title: editing ? '编辑测评项目' : '新建测评项目',
      wide: true,
      html: `
        <div class="form-grid">
          <div class="field full"><label>项目名称 <span class="req">*</span></label><input id="pj-name" type="text" value="${esc(p.name || '')}" placeholder="例如：2026年度数据安全风险评估项目" /></div>
          <div class="field full"><label>项目说明</label><input id="pj-desc" type="text" value="${esc(p.description || '')}" placeholder="可选，说明评估对象、范围或周期" /></div>
          <div class="field full"><label>测评标准 <span class="req">*</span></label><select id="pj-standard">${stdOptions}</select></div>
          <div class="field full">
            <label>脱敏策略</label>
            <div class="flex gap-8 wrap" style="align-items:center;margin-bottom:8px">
              <select id="pj-sensitive-mode" style="width:auto;min-width:160px">
                <option value="inherit" ${sensMode === 'inherit' ? 'selected' : ''}>继承全局</option>
                <option value="on" ${sensMode === 'on' ? 'selected' : ''}>强制开启</option>
                <option value="off" ${sensMode === 'off' ? 'selected' : ''}>强制关闭</option>
              </select>
              <span class="hint">不选则继承全局</span>
            </div>
            <div class="rule-grid" id="pj-rules">${rulesHtml}</div>
          </div>
          <div class="field full"><label>项目材料（可多选，之后可在项目页/对话中继续上传）</label><div class="checkbox-grid" id="pj-docs">${docsHtml}</div></div>
        </div>`,
      footer: `<button class="btn" id="pj-cancel">取消</button><button class="btn btn-primary" id="pj-save">${editing ? '保存修改' : '创建项目'}</button>`,
      onMount(root) {
        $('#pj-cancel', root).onclick = () => closeModal();
        $('#pj-save', root).onclick = async () => {
          const body = {
            name: $('#pj-name', root).value.trim(),
            description: $('#pj-desc', root).value.trim(),
            standard_id: $('#pj-standard', root).value,
            doc_ids: Array.from(root.querySelectorAll('input[name=proj-doc]:checked')).map(x => x.value),
          };
          if (!body.name) { toast('项目名称不能为空', 'error'); return; }
          if (!body.standard_id) { toast('请选择测评标准', 'error'); return; }
          const sensModeValue = $('#pj-sensitive-mode', root).value;
          const ruleIds = Array.from(root.querySelectorAll('input[name=pj-rule]:checked')).map(x => x.value);
          const hadPolicy = editing && (existing.sensitive_sanitize != null || (existing.sensitive_rule_ids || []).length > 0);
          const btn = $('#pj-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            const saved = await api(editing ? '/api/projects/' + encodeURIComponent(existing.id) : '/api/projects', {
              method: editing ? 'PATCH' : 'POST', body,
            });
            const projectId = editing ? existing.id : (saved.project && saved.project.id);
            if (projectId && (sensModeValue !== 'inherit' || ruleIds.length || hadPolicy)) {
              await api('/api/projects/' + encodeURIComponent(projectId) + '/sensitive', {
                method: 'PUT', body: { mode: sensModeValue, rule_ids: ruleIds },
              });
            }
            closeModal();
            toast(editing ? '项目已更新' : '项目已创建', 'success');
            await loadProjects();
            App.refreshStatus();
            if (typeof opts.onSaved === 'function' && saved && saved.project) {
              try { opts.onSaved(saved.project); } catch (e) { /* ignore */ }
            }
          } catch (err) {
            btn.disabled = false; btn.textContent = editing ? '保存修改' : '创建项目';
            toast(err.message, 'error');
          }
        };
      },
    });
  }

  App.openProjectEditor = function (existing, onSaved) {
    return openProjectModal(existing, { onSaved });
  };

  App.openScenarioProject = async function (kind, onSaved) {
    const year = new Date().getFullYear();
    const map = {
      djbh: { standardId: 'builtin-djbh-level3', defaultName: `${year}年度等保测评项目` },
      'data-security': { standardId: 'builtin-gbt45577', defaultName: `${year}年度数据安全风险评估项目` },
      other: { standardId: '', defaultName: `${year}年度合规测评项目` },
    };
    const conf = map[kind] || map.other;
    try { await loadRefs(); } catch (e) { /* open modal will show its own error if needed */ }
    const hasStd = (App.state.standards || []).some(s => s.id === conf.standardId);
    return openProjectModal(null, {
      standardId: hasStd ? conf.standardId : '',
      defaultName: conf.defaultName,
      onSaved,
    });
  };

  App.pages.projects = async function (view) {
    view.innerHTML = `
      <div class="page-head">
        <div><h2>测评项目</h2></div>
        <div class="page-actions">
          <button class="btn" id="pj-refresh">刷新</button>
          <button class="btn btn-primary" id="pj-add">+ 新建项目</button>
          <input id="proj-upload-file" type="file" multiple accept=".pdf,.docx,.xlsx,.pptx,.txt,.md,.csv,.json,.html" class="hidden" />
        </div>
      </div>
      <div class="card-grid project-grid" id="projects-grid"></div>
      <div id="projects-pager"></div>`;
    $('#pj-refresh', view).onclick = async () => { await loadRefs(); await loadProjects(); toast('项目已刷新', 'info', 1600); };
    $('#pj-add', view).onclick = () => openProjectModal(null);
    const fileInput = $('#proj-upload-file', view);
    fileInput.onchange = () => {
      const pid = fileInput.dataset.projectId;
      const files = Array.from(fileInput.files || []);
      if (files.length && pid) uploadProjectFiles(files, pid);
    };
    await loadRefs();
    await loadProjects();
  };
})();
