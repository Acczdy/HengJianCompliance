/* Chat page: sessions, streaming, tool traces, context binding */
(function () {
  const S = App.state.chat;
  const SESSION_KEY = 'zhijian.chat.session';
  let renderPending = false;
  let stopRequested = false;
  let activeStream = null;
  let graphPanel = null;
  let graphModalPanel = null;
  let graphRefreshTimer = null;
  const assetNameCache = {};
  const assetNameLoading = new Set();
  const DEFAULT_QUICK_PROMPTS = [
    '列出当前标准库和材料库的基本情况',
    '检查当前材料能支撑哪些测评指标，并列出证据缺口',
    '根据当前绑定的标准生成全部测评记录',
    '根据当前项目和测评记录生成整体报告',
  ];
  const AGENT_ICONS = { general: '综', djbh: '等', 'data-security': '数', 'report-writer': '报', 'asset-checker': '资' };

  const UPLOAD_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></svg>';

  function storedSessionId() {
    try { return localStorage.getItem(SESSION_KEY) || ''; } catch (e) { return ''; }
  }
  function saveStoredSession(id) {
    try {
      if (id) localStorage.setItem(SESSION_KEY, id);
      else localStorage.removeItem(SESSION_KEY);
    } catch (e) { /* ignore */ }
  }
  function detachStream() {
    const st = activeStream;
    activeStream = null;
    if (st) {
      st.detached = true;
      try { if (st.controller) st.controller.abort(); } catch (e) { /* ignore */ }
    }
    if (S.controller) {
      try { S.controller.abort(); } catch (e) { /* ignore */ }
    }
    S.controller = null;
  }
  function hasProject(sess) { return !!(sess && sess.project_id); }
  function hasGraphBinding(sess) { return !!(sess && (sess.project_id || sess.standard_id)); }

  function defaultGraphMode(sess) {
    if (!sess || !hasGraphBinding(sess)) return 'asset';
    if (!sess.project_id) return 'indicator';
    if (!sess.standard_id) return 'asset';
    return sess.asset_id ? 'asset' : 'indicator';
  }

  function currentEls() {
    return {
      messages: document.getElementById('chat-messages'),
      input: document.getElementById('chat-input'),
      send: document.getElementById('chat-send'),
      stop: document.getElementById('chat-stop'),
      title: document.getElementById('chat-title'),
      chips: document.getElementById('chat-chips'),
      stdSelect: document.getElementById('chat-standard-select'),
      agentSelect: document.getElementById('chat-agent-select'),
      uploadBtn: document.getElementById('chat-upload-btn'),
      fileInput: document.getElementById('chat-file'),
      templateBtn: document.getElementById('chat-template-btn'),
      overlay: document.getElementById('chat-drop-overlay'),
      materials: document.getElementById('chat-materials'),
      sessionList: document.getElementById('session-list'),
      panel: document.getElementById('chat-panel'),
      graphPanelEl: document.getElementById('chat-graph-panel'),
      graphBody: document.getElementById('chat-graph-body'),
      graphToggle: document.getElementById('chat-graph-toggle'),
    };
  }

  async function ensureRefs(force = false) {
    const tasks = [];
    if (force || !App.state.standards.length) tasks.push(api('/api/standards').then(d => { App.state.standards = d.standards || []; }));
    if (force || !App.state.evidence.length) tasks.push(api('/api/evidence').then(d => { App.state.evidence = d.documents || []; }));
    if (force || !App.state.config) tasks.push(api('/api/runtime-config').then(d => { App.state.config = d; }));
    if (force || !App.state.projects) tasks.push(api('/api/projects').then(d => { App.state.projects = d.projects || []; }).catch(() => {}));
    if (force || !Array.isArray(App.state.agents) || !App.state.agents.length) {
      tasks.push(api('/api/agents').then(d => { App.state.agents = d.agents || []; }).catch(() => { App.state.agents = App.state.agents || []; }));
    }
    await Promise.all(tasks);
    populateStandardSelect();
    populateAgentSelect();
  }

  function agentList() {
    return Array.isArray(App.state.agents) ? App.state.agents : [];
  }
  async function ensureAgentsLoaded() {
    if (agentList().length) return;
    try {
      const d = await api('/api/agents');
      App.state.agents = d.agents || [];
    } catch (e) {
      App.state.agents = App.state.agents || [];
    }
  }
  function agentName(agent) {
    return (agent && (agent.name || agent.id)) || '';
  }
  function currentAgentId() {
    const sess = S.session;
    if (!sess) return '';
    if (sess.agent_id) return sess.agent_id;
    if (sess.agent && typeof sess.agent === 'object' && sess.agent.id) return sess.agent.id;
    return '';
  }
  function agentProfileFor(sess) {
    const nested = (sess && sess.agent && typeof sess.agent === 'object' && sess.agent.id) ? sess.agent : null;
    const id = (sess && sess.agent_id) || (nested && nested.id) || '';
    if (id) {
      if (S.agent && S.agent.id === id) return S.agent;
      const found = agentList().find(a => a.id === id);
      if (found) return found;
      if (nested) return nested;
    }
    if (nested && !id) return nested;
    return agentList().find(a => a.id === 'general') || agentList()[0] || null;
  }
  function agentOptionsHtml(selectedId) {
    const list = agentList();
    const sel = selectedId || 'general';
    if (!list.length) {
      return `<option value="general" selected>综合测评智能体</option>`;
    }
    const parts = [];
    let hasSelected = false;
    list.forEach(a => {
      if (!a || !a.id) return;
      if (a.id === sel) hasSelected = true;
      parts.push(`<option value="${esc(a.id)}" ${a.id === sel ? 'selected' : ''}>${esc(a.name || a.id)}</option>`);
    });
    if (!hasSelected && sel !== 'general') {
      parts.unshift(`<option value="${esc(sel)}" selected>${esc((S.agent && S.agent.id === sel && S.agent.name) || sel)}</option>`);
    }
    if (sel === 'general' && !list.some(a => a.id === 'general')) {
      parts.unshift(`<option value="general" selected>综合测评智能体</option>`);
    }
    return parts.join('');
  }
  function agentHint(agent) {
    if (!agent) return '选择智能体来完成对话任务。';
    const desc = agent.description || '暂无描述';
    const extra = [];
    if (agent.skill_ids && agent.skill_ids.length) extra.push(`技能：${agent.skill_ids.join('、')}`);
    if (agent.standard_types && agent.standard_types.length) extra.push(`标准：${agent.standard_types.join('、')}`);
    return extra.length ? `${desc}（${extra.join('；')}）` : desc;
  }
  function populateAgentSelect() {
    const sel = document.getElementById('chat-agent-select');
    if (!sel) return;
    const cur = currentAgentId() || 'general';
    sel.innerHTML = agentOptionsHtml(cur);
    sel.value = cur;
    if (sel.value !== cur) sel.value = 'general';
    const prof = agentProfileFor(S.session);
    sel.title = prof ? `当前智能体：${agentName(prof)}` : '选择智能体';
  }
  function agentFieldHtml(selectId, selectedId) {
    const cur = selectedId || 'general';
    const prof = agentList().find(a => a.id === cur) || agentList().find(a => a.id === 'general') || null;
    return `<select id="${selectId}">${agentOptionsHtml(cur)}</select><div class="hint" id="${selectId}-hint" style="margin-top:4px">${esc(agentHint(prof))}</div>`;
  }
  function bindAgentHint(root, selectId) {
    const sel = $('#' + selectId, root);
    const hint = $('#' + selectId + '-hint', root);
    if (!sel || !hint) return;
    sel.onchange = () => {
      const prof = agentList().find(a => a.id === sel.value) || null;
      hint.textContent = agentHint(prof);
    };
  }
  async function changeAgent(value) {
    value = String(value || '').trim() || 'general';
    const sel = currentEls().agentSelect;
    const prev = currentAgentId() || 'general';
    if (S.busy) {
      toast('当前会话正在生成，请先停止或稍候', 'info');
      if (sel) sel.value = prev;
      return;
    }
    const list = agentList();
    if (list.length && !list.some(a => a.id === value) && value !== 'general') {
      toast('所选智能体不可用', 'error');
      if (sel) sel.value = prev;
      return;
    }
    if (S.sessionId) {
      try {
        if (sel) sel.disabled = true;
        const data = await api('/api/sessions/' + encodeURIComponent(S.sessionId), { method: 'PATCH', body: { agent_id: value } });
        if (data && data.session) S.session = data.session;
        if (data && data.agent) S.agent = data.agent;
        if (S.session) S.session.agent_id = (data && data.session && data.session.agent_id) || value;
        S.current = null;
        toast('已切换智能体', 'success');
        await loadSessions(false).catch(() => {});
        await selectSession(S.sessionId);
      } catch (err) {
        if (sel) sel.value = prev;
        toast(err.message || String(err), 'error');
      } finally {
        if (sel) { sel.disabled = false; renderHeader(); }
      }
      return;
    }
    try {
      await createDefaultSession(undefined, value);
      toast('已切换智能体', 'success');
    } catch (err) {
      if (sel) sel.value = prev;
      toast(err.message || String(err), 'error');
      renderHeader();
    }
  }

  async function refreshContextRefs() {
    try {
      const [cfg, projs] = await Promise.all([api('/api/runtime-config'), api('/api/projects')]);
      App.state.config = cfg;
      App.state.projects = projs.projects || [];
    } catch (e) { /* ignore */ }
  }

  function assetLabel(id) {
    return assetNameCache[id] || id;
  }
  function ensureAssetName(id) {
    if (!id || assetNameCache[id] || assetNameLoading.has(id)) return;
    assetNameLoading.add(id);
    api('/api/assets/' + encodeURIComponent(id)).then(d => {
      const a = d && d.asset;
      assetNameCache[id] = (a && (a.name || a.host)) || id;
    }).catch(() => {
      assetNameCache[id] = id;
    }).finally(() => {
      assetNameLoading.delete(id);
      if (S.session && S.session.asset_id === id) renderHeader();
    });
  }

  function sensitiveState(sess) {
    const cfg = App.state.config || {};
    const proj = sess && sess.project_id
      ? ((S.project && S.project.id === sess.project_id ? S.project : null) || (App.state.projects || []).find(p => p.id === sess.project_id) || null)
      : null;
    const override = !!(proj && typeof proj.sensitive_sanitize === 'boolean');
    return { enabled: override ? proj.sensitive_sanitize : cfg.sensitive_sanitize !== false, override };
  }

  async function startGraphAssessment(data) {
    const nodes = (data && data.nodes) || [];
    const assetNode = nodes.find(n => n.type === 'asset' && n.meta && n.meta.selected) || nodes.find(n => n.type === 'asset');
    if (!assetNode || !assetNode.asset_id) { location.hash = '#/assets'; return; }
    try {
      await App.startChatAssessment({
        projectId: S.session && S.session.project_id,
        assetIds: [assetNode.asset_id],
        title: '资产测评 · ' + (assetNode.label || assetNode.asset_id),
        prompt: `请对资产「${assetNode.label || assetNode.asset_id}」（asset_id=${assetNode.asset_id}）执行只读核查：必须实际调用 run_asset_assessment（asset_id=${assetNode.asset_id}）完成逐项检查，不要仅查询历史记录；完成后汇总测评结论、风险项与整改建议。`,
      });
    } catch (e) {
      toast(e.message || String(e), 'error');
    }
  }

  function ensureGraphPanel() {
    const body = document.getElementById('chat-graph-body');
    if (!body || !App.GraphPanel) { graphPanel = null; return; }
    if (graphPanel && graphPanel.container === body && graphPanel.alive()) return;
    if (graphPanel) { try { graphPanel.destroy(); } catch (e) { /* ignore */ } graphPanel = null; }
    graphPanel = new App.GraphPanel(body, { onExpand: openGraphModal, onAssess: startGraphAssessment });
    graphPanel.mount();
  }

  const GRAPH_WIDTH_KEY = 'zhijian.chat.graphWidth';

  function applyGraphWidth(px) {
    const layout = document.querySelector('.chat-layout');
    if (!layout) return;
    if (px > 0) layout.style.setProperty('--graph-w', Math.round(px) + 'px');
    else layout.style.removeProperty('--graph-w');
  }

  function initGraphResizer() {
    const layout = document.querySelector('.chat-layout');
    const handle = document.getElementById('graph-resizer');
    const panel = document.getElementById('chat-graph-panel');
    if (!layout || !handle || !panel) return;
    let saved = 0;
    try { saved = Number(localStorage.getItem(GRAPH_WIDTH_KEY)) || 0; } catch (e) { saved = 0; }
    if (saved > 0) applyGraphWidth(saved);
    let drag = null;
    handle.addEventListener('pointerdown', e => {
      if (e.button != null && e.button !== 0) return;
      const rect = panel.getBoundingClientRect();
      drag = { id: e.pointerId, startX: e.clientX, startW: rect.width };
      handle.classList.add('dragging');
      try { handle.setPointerCapture(e.pointerId); } catch (err) { /* ignore */ }
      e.preventDefault();
    });
    handle.addEventListener('pointermove', e => {
      if (!drag || e.pointerId !== drag.id) return;
      const layoutW = layout.getBoundingClientRect().width;
      const sessionEl = layout.querySelector('.session-panel');
      const sessionW = sessionEl ? sessionEl.getBoundingClientRect().width : 0;
      const minW = Math.min(320, Math.max(260, window.innerWidth * 0.22));
      const maxW = Math.max(minW, Math.min(window.innerWidth * 0.52, layoutW - sessionW - 380));
      const next = Math.max(minW, Math.min(maxW, drag.startW - (e.clientX - drag.startX)));
      layout.style.setProperty('--graph-w', Math.round(next) + 'px');
      if (graphPanel && graphPanel.alive()) graphPanel.fit();
    });
    const endDrag = e => {
      if (!drag) return;
      if (e && e.pointerId != null && e.pointerId !== drag.id) return;
      drag = null;
      handle.classList.remove('dragging');
      try { handle.releasePointerCapture(e.pointerId); } catch (err) { /* ignore */ }
      try { localStorage.setItem(GRAPH_WIDTH_KEY, String(Math.round(panel.getBoundingClientRect().width))); } catch (err) { /* ignore */ }
      if (graphPanel && graphPanel.alive()) graphPanel.fit();
    };
    handle.addEventListener('pointerup', endDrag);
    handle.addEventListener('pointercancel', endDrag);
    handle.addEventListener('dblclick', () => {
      layout.style.removeProperty('--graph-w');
      try { localStorage.removeItem(GRAPH_WIDTH_KEY); } catch (e) { /* ignore */ }
      if (graphPanel && graphPanel.alive()) graphPanel.fit();
    });
  }

  function openGraphModal() {
    if (!S.sessionId || !hasGraphBinding(S.session)) return;
    if (graphModalPanel) { graphModalPanel.refresh(); return; }
    openModal({
      title: '合规视图',
      xl: true,
      html: `<div class="graph-modal-body" id="graph-modal-body"></div>`,
      onMount(root) {
        const modal = root.querySelector('.modal');
        if (modal) modal.classList.add('graph-modal');
        const body = root.querySelector('#graph-modal-body');
        graphModalPanel = new App.GraphPanel(body, { onAssess: startGraphAssessment });
        graphModalPanel.mount();
        graphModalPanel.setSession(S.sessionId, {
          force: true, reset: true,
          hasProject: !!(S.session && S.session.project_id),
          mode: graphPanel ? graphPanel.mode : defaultGraphMode(S.session),
          fit: true,
        });
      },
      onClose() {
        if (graphModalPanel) {
          try { graphModalPanel.destroy(); } catch (e) { /* ignore */ }
          graphModalPanel = null;
        }
      },
    });
  }

  function syncGraphChrome() {
    const els = currentEls();
    const canGraph = hasGraphBinding(S.session);
    if (!canGraph && S.graphOpen) {
      S.graphOpen = false;
      if (graphPanel && typeof graphPanel.stopTimers === 'function') graphPanel.stopTimers();
    }
    const show = !!S.graphOpen && canGraph;
    if (els.graphToggle) {
      els.graphToggle.disabled = !canGraph;
      els.graphToggle.classList.toggle('active', show);
      els.graphToggle.title = canGraph ? '查看当前会话的项目/资产/标准合规视图' : '当前会话未绑定项目或标准，无法查看合规视图';
      els.graphToggle.setAttribute('aria-pressed', show ? 'true' : 'false');
    }
    if (els.graphPanelEl) els.graphPanelEl.classList.toggle('hidden', !show);
    const resizer = document.getElementById('graph-resizer');
    if (resizer) resizer.classList.toggle('hidden', !show);
    const layout = document.querySelector('.chat-layout');
    if (layout) layout.classList.toggle('graph-open', show);
  }

  function syncGraphPanel(opts) {
    opts = opts || {};
    if (!S.graphOpen || !S.session || !hasGraphBinding(S.session) || !S.sessionId) return;
    ensureGraphPanel();
    if (!graphPanel) return;
    const hasProj = hasProject(S.session);
    if (graphPanel.sessionId !== S.sessionId) {
      graphPanel.setSession(S.sessionId, { reset: true, hasProject: hasProj, mode: defaultGraphMode(S.session) });
    } else if (opts.force || opts.reset) {
      graphPanel.setSession(S.sessionId, {
        force: true, reset: !!opts.reset, hasProject: hasProj,
        mode: opts.reset ? defaultGraphMode(S.session) : '',
      });
    } else {
      graphPanel.refresh();
    }
    if (opts.fit) {
      requestAnimationFrame(() => { if (graphPanel && S.graphOpen) graphPanel.fit(); });
    }
  }

  function openGraphPanel(open, opts) {
    opts = opts || {};
    if (!open) {
      S.graphOpen = false;
      if (graphRefreshTimer) { clearTimeout(graphRefreshTimer); graphRefreshTimer = null; }
      if (graphPanel && typeof graphPanel.stopTimers === 'function') graphPanel.stopTimers();
      syncGraphChrome();
      return;
    }
    if (!hasGraphBinding(S.session)) {
      if (!opts.silent) toast('当前会话未绑定项目或标准，无法查看合规视图', 'info');
      S.graphOpen = false;
      syncGraphChrome();
      return;
    }
    S.graphOpen = true;
    syncGraphChrome();
    syncGraphPanel({ force: !!opts.force, reset: !!opts.reset, fit: opts.fit !== false });
  }

  // Keep an explicitly opened graph panel in sync when the session binding changes.
  // Never auto-open: the panel stays collapsed by default on every chat mount.
  function syncGraphAfterBindingChange(reset) {
    if (!hasGraphBinding(S.session)) {
      S.graphOpen = false;
      syncGraphChrome();
      if (graphPanel) graphPanel.setSession(null);
      return;
    }
    syncGraphChrome();
    if (S.graphOpen) syncGraphPanel({ force: true, reset: reset !== false, fit: true });
  }

  function refreshGraphNow() {
    if (graphRefreshTimer) { clearTimeout(graphRefreshTimer); graphRefreshTimer = null; }
    if (S.graphOpen && graphPanel) graphPanel.refresh();
    if (graphModalPanel) graphModalPanel.refresh();
  }
  function refreshGraphSoon(delay = 300) {
    if (!S.graphOpen || !graphPanel) return;
    if (graphRefreshTimer) clearTimeout(graphRefreshTimer);
    graphRefreshTimer = setTimeout(() => {
      graphRefreshTimer = null;
      if (graphPanel && S.graphOpen) graphPanel.refresh();
    }, delay);
  }

  function standardName(id) {
    const s = App.state.standards.find(x => x.id === id);
    return s ? s.name : '';
  }
  function standardLabel(s) {
    if (!s) return '';
    return standardOptionLabel(s);
  }
  function standardOptionsHtml(selectedId) {
    return [`<option value="">不绑定标准</option>`].concat((App.state.standards || []).map(s =>
      `<option value="${esc(s.id)}" ${s.id === selectedId ? 'selected' : ''}>${esc(standardLabel(s))}${s.indicator_count != null ? `（${Number(s.indicator_count) || 0} 项）` : ''}</option>`
    )).join('');
  }

  function populateStandardSelect() {
    const sel = document.getElementById('chat-standard-select');
    if (!sel) return;
    const cur = (S.session && S.session.standard_id) || '';
    sel.innerHTML = standardOptionsHtml('');
    sel.value = cur;
    if (sel.value !== cur) sel.value = '';
    const opt = sel.options[sel.selectedIndex];
    const full = opt && opt.value ? opt.textContent.replace(/（\d+ 项）$/, '') : '选择测评标准';
    sel.title = full || '选择测评标准';
    const field = sel.closest('.chat-config-field');
    if (field) field.title = sel.title;
  }
  function docName(id) {
    const d = App.state.evidence.find(x => x.id === id);
    return d ? d.name : id;
  }

  function fileTypeOf(d) {
    if (!d) return 'FILE';
    let t = (d.type || '').toLowerCase();
    if (!t && d.filename) t = String(d.filename).split('.').pop().toLowerCase();
    return (t || 'file').toUpperCase();
  }
  function fileCardHtml(d) {
    const type = fileTypeOf(d);
    const meta = [type, d.size ? fmtSize(d.size) : '', d.chunk_count != null ? `${d.chunk_count} 个片段` : ''].filter(Boolean).join(' · ');
    return `<div class="chat-file-card">
      <div class="file-type-badge">${esc(type)}</div>
      <div class="file-card-info">
        <div class="file-card-name" title="${esc(d.name || d.id)}">${esc(d.name || d.id)}</div>
        <div class="file-card-meta">${esc(meta || '已解析并建立索引')}</div>
      </div>
      <span class="badge badge-green file-bound-badge">已绑定</span>
      <button class="btn btn-ghost btn-sm" data-file-view="${esc(d.id)}">查看</button>
    </div>`;
  }
  function filesMessageHtml(m) {
    const files = m.files || [];
    const target = (S.session && S.session.project_id) ? '项目' : '会话';
    return `<div class="chat-files-message">
      <div class="chat-files-head"><span class="files-check">✓</span><span>已上传并绑定到当前${target}</span><span class="badge badge-blue">${files.length} 份材料</span></div>
      <div class="chat-file-grid">${files.map(fileCardHtml).join('')}</div>
    </div>`;
  }
  function renderMaterials() {
    const bar = currentEls().materials;
    if (!bar) return;
    const ids = (S.session && S.session.doc_ids) || [];
    if (!ids.length) {
      bar.classList.add('hidden');
      bar.innerHTML = '';
      return;
    }
    const docs = ids.map(id => (App.state.evidence || []).find(d => d.id === id) || { id, name: id, type: '', size: 0, chunk_count: 0 });
    bar.classList.remove('hidden');
    bar.innerHTML = `<div class="chat-materials-head"><span class="materials-title">会话材料</span><span class="badge badge-gray">${docs.length} 份</span><span class="hint">已绑定，点击查看正文</span></div>
      <div class="chat-materials-list">${docs.map(d => `<button class="material-pill" data-file-view="${esc(d.id)}" title="${esc(d.name || d.id)}"><span class="file-type-badge small">${esc(fileTypeOf(d))}</span><span class="material-pill-name">${esc(d.name || d.id)}</span><span class="material-pill-check">已解析</span></button>`).join('')}</div>`;
    bar.querySelectorAll('[data-file-view]').forEach(btn => {
      btn.onclick = () => openFilePreview(btn.dataset.fileView);
    });
  }
  function openFilePreview(id) {
    if (App.openEvidencePreview) App.openEvidencePreview(id);
    else toast('材料预览不可用', 'error');
  }

  async function loadSessions(selectFirst = true) {
    const data = await api('/api/sessions');
    App.state.sessions = data.sessions || [];
    renderSessionList();
    if (!S.sessionId && selectFirst && App.state.sessions.length) {
      const stored = storedSessionId();
      const pick = (stored && App.state.sessions.find(s => s.id === stored)) || App.state.sessions[0];
      await selectSession(pick.id);
    } else if (S.sessionId && !App.state.sessions.some(s => s.id === S.sessionId)) {
      S.sessionId = null; S.session = null; S.messages = [];
      saveStoredSession('');
      renderHeader(); renderMessages();
    }
  }

  function renderSessionList() {
    const el = currentEls().sessionList;
    if (!el) return;
    if (!App.state.sessions.length) {
      el.innerHTML = `<div class="empty" style="padding:24px 10px"><p>还没有会话<br/>点击“新建”开始对话</p></div>`;
      return;
    }
    el.innerHTML = App.state.sessions.map(s => {
      const std = s.standard_id ? standardName(s.standard_id) : '';
      const meta = [s.message_count ? `${s.message_count} 条消息` : '暂无消息', std || '', fmtDate(s.updated_at)].filter(Boolean).join(' · ');
      return `<div class="session-item ${s.id === S.sessionId ? 'active' : ''}" data-id="${esc(s.id)}">
        <div class="session-title">${esc(s.title || '新会话')}</div>
        <div class="session-meta">${esc(meta)}</div>
        <button class="session-del" data-del="${esc(s.id)}" title="删除会话">×</button>
      </div>`;
    }).join('');
    el.querySelectorAll('.session-item').forEach(item => {
      item.onclick = e => {
        if (e.target.closest('.session-del')) return;
        selectSession(item.dataset.id);
      };
    });
    el.querySelectorAll('.session-del').forEach(btn => {
      btn.onclick = async e => {
        e.stopPropagation();
        const ok = await confirmDialog('删除会话', '删除后会话记录和上下文将被移除，确定继续吗？', '删除');
        if (!ok) return;
        try {
          await api('/api/sessions/' + encodeURIComponent(btn.dataset.del), { method: 'DELETE' });
          if (S.sessionId === btn.dataset.del) {
            detachStream();
            S.sessionId = null; S.session = null; S.messages = []; S.current = null; S.busy = false; S.streaming = false;
            saveStoredSession('');
          }
          toast('会话已删除', 'success');
          await loadSessions(true);
          if (!S.sessionId) { renderHeader(); renderMessages(); }
        } catch (err) { toast(err.message, 'error'); }
      };
    });
  }

  function syncStopButtons() {
    const busy = !!S.busy;
    const els = currentEls();
    if (els.stop) els.stop.classList.toggle('hidden', !busy);
    const sendBtn = document.getElementById('chat-send');
    const stopBtn = document.getElementById('chat-stop-composer');
    const runState = document.getElementById('chat-run-state');
    const stateHint = document.getElementById('composer-state-hint');
    if (sendBtn) {
      sendBtn.classList.toggle('hidden', busy);
      sendBtn.disabled = busy;
    }
    if (stopBtn) {
      stopBtn.classList.toggle('hidden', !busy);
      stopBtn.disabled = false;
    }
    if (runState) runState.classList.toggle('hidden', !busy);
    if (els.input) els.input.placeholder = busy ? '任务执行中，可点击右侧停止…' : '输入任务或问题…';
    if (stateHint) stateHint.textContent = busy ? '正在生成，可随时停止当前任务' : '';
    if (els.panel) els.panel.classList.toggle('is-busy', busy);
    if (els.uploadBtn) els.uploadBtn.disabled = busy || uploading;
  }

  function renderHeader() {
    const els = currentEls();
    if (!els.title) return;
    const sess = S.session;
    if (els.stdSelect) {
      const sid = (sess && sess.standard_id) || '';
      populateStandardSelect();
      els.stdSelect.value = sid;
      if (els.stdSelect.value !== sid) els.stdSelect.value = '';
    }
    populateAgentSelect();
    syncStopButtons();
    const graphSub = document.getElementById('chat-graph-sub');
    if (!sess) {
      els.title.textContent = '智能对话';
      els.title.title = '智能对话';
      els.chips.innerHTML = '';
      if (graphSub) { graphSub.textContent = ''; graphSub.title = ''; }
      renderMaterials();
      syncGraphChrome();
      return;
    }
    els.title.textContent = sess.title || '新会话';
    els.title.title = sess.title || '新会话';
    const chips = [];
    const proj = sess.project_id
      ? ((S.project && S.project.id === sess.project_id ? S.project : null) || (App.state.projects || []).find(p => p.id === sess.project_id) || null)
      : null;
    if (sess.project_id) {
      chips.push(`<span class="chip chip-project" title="所属项目：${esc((proj && proj.name) || sess.project_id)}">项目：${esc((proj && proj.name) || sess.project_id)}</span>`);
    }
    if (sess.asset_id) {
      ensureAssetName(sess.asset_id);
      chips.push(`<span class="chip chip-asset" title="绑定资产：${esc(assetLabel(sess.asset_id))}">资产：${esc(assetLabel(sess.asset_id))}</span>`);
    }
    const sens = sensitiveState(sess);
    chips.push(`<button type="button" class="chip chip-sensitive ${sens.enabled ? 'on' : 'off'}" id="chip-sensitive" title="点击前往系统设置 · 脱敏网关">脱敏：${sens.enabled ? '开启' : '关闭'}${sens.override ? '（项目）' : ''}</button>`);
    els.chips.innerHTML = chips.join('');
    const sensChip = els.chips.querySelector('#chip-sensitive');
    if (sensChip) sensChip.onclick = () => {
      if (!App.hasPerm('sensitive')) { toast('当前账号无脱敏网关权限', 'info'); return; }
      App.state.settingsTab = 'sensitive';
      location.hash = '#/settings';
    };
    if (graphSub) {
      const subParts = [];
      if (sess.project_id) subParts.push('项目：' + ((proj && proj.name) || sess.project_id));
      if (sess.asset_id) subParts.push('资产：' + assetLabel(sess.asset_id));
      if (sess.standard_id) subParts.push('标准：' + (standardName(sess.standard_id) || sess.standard_id));
      const subText = subParts.join(' · ');
      graphSub.textContent = subText;
      graphSub.title = subText;
    }
    renderMaterials();
    syncGraphChrome();
  }

  const TOOL_LABELS = {
    Skill: '加载技能',
    run_asset_assessment: '远程只读核查',
    get_asset_run: '核查记录详情',
    list_asset_runs: '核查记录列表',
    get_asset_check_catalog: '检查项目录',
    list_assets: '资产清单',
    list_projects: '项目列表',
    list_standards: '标准列表',
    get_indicators: '标准指标',
    search_evidence: '材料检索',
    get_evidence_document: '材料详情',
    list_evidence: '材料列表',
    generate_standard_records: '批量生成测评记录',
    generate_assessment_record: '生成测评记录',
    get_assessment_record: '测评记录详情',
    list_assessment_records: '测评记录列表',
    list_report_templates: '报告模板',
    generate_project_report: '生成整体报告',
    generate_report: '生成整体报告',
  };
  const TOOL_STATUS_TONES = {
    pass: ['通过', 'green'], ok: ['通过', 'green'],
    warn: ['警告', 'orange'], warning: ['警告', 'orange'],
    fail: ['不符合', 'red'], failed: ['不符合', 'red'],
    error: ['异常', 'purple'], info: ['信息', 'blue'],
    pending: ['待执行', 'gray'], running: ['执行中', 'blue'],
  };

  function toolStatusMeta(status) {
    const s = String(status || 'pending').toLowerCase();
    return TOOL_STATUS_TONES[s] || [status || '待执行', 'gray'];
  }
  function toolLabel(name) { return TOOL_LABELS[name] || name || '工具调用'; }
  function regexEsc(v) { return String(v).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }
  function extractToolNum(raw, key) {
    const m = String(raw || '').match(new RegExp('"' + regexEsc(key) + '"\\s*:\\s*(\\d+)'));
    return m ? Number(m[1]) : null;
  }
  function extractToolStr(raw, key) {
    const m = String(raw || '').match(new RegExp('"' + regexEsc(key) + '"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"'));
    if (!m) return '';
    try { return JSON.parse('"' + m[1] + '"'); } catch (e) { return m[1]; }
  }
  function parseToolResult(t) {
    if (!t || t.result === undefined) return null;
    const name = t.name || '';
    const raw = String(t.result == null ? '' : t.result).trim();
    if (!raw) return null;
    let data = null;
    try { const d = JSON.parse(raw); if (d && typeof d === 'object') data = d; } catch (e) { /* truncated result: extract fields below */ }
    const num = (obj, keys) => {
      if (obj) {
        for (const k of keys) if (obj[k] != null && isFinite(Number(obj[k]))) return Number(obj[k]);
      }
      for (const k of keys) {
        const n = extractToolNum(raw, k);
        if (n != null) return n;
      }
      return 0;
    };
    const str = (obj, keys) => {
      if (obj) {
        for (const k of keys) if (obj[k] != null && obj[k] !== '') return String(obj[k]);
      }
      for (const k of keys) {
        const v = extractToolStr(raw, k);
        if (v) return v;
      }
      return '';
    };
    if (name === 'generate_standard_records') {
      const total = data ? Number(data.total || 0) : extractToolNum(raw, 'total');
      if (total == null) return null;
      const succeeded = data ? Number(data.succeeded || 0) : (extractToolNum(raw, 'succeeded') || 0);
      const failed = data ? Number(data.failed || 0) : (extractToolNum(raw, 'failed') || 0);
      const conclusions = {};
      if (data && Array.isArray(data.records)) {
        data.records.forEach(r => {
          const c = r && r.conclusion;
          if (c) conclusions[c] = (conclusions[c] || 0) + 1;
        });
      }
      return { kind: 'batch', total, succeeded, failed, conclusions, message: str(data, ['message']) };
    }
    if (name === 'run_asset_assessment') {
      const total = data ? Number(data.total || 0) : extractToolNum(raw, 'total');
      if (total == null) return null;
      const results = data && Array.isArray(data.results) ? data.results : null;
      let infoCount = 0;
      if (results) infoCount = results.filter(r => String((r && r.status) || '').toLowerCase() === 'info').length;
      return {
        kind: 'asset-run',
        assetName: str(data, ['asset_name']),
        total,
        completed: num(data, ['completed']),
        passed: num(data, ['passed']),
        warnings: num(data, ['warnings']),
        failed: num(data, ['failed']),
        errors: num(data, ['errors']),
        infoCount,
        conclusion: str(data, ['conclusion']),
        risk: str(data, ['risk_level']),
        status: str(data, ['status']),
        results,
      };
    }
    if (name === 'get_assessment_record') {
      if (!data) return null;
      return {
        kind: 'record',
        title: String(data.indicator_title || data.indicator_id || '测评指标'),
        clause: String(data.clause || ''),
        conclusion: String(data.conclusion || ''),
        risk: String(data.risk_level || ''),
        analysis: String(data.analysis || ''),
      };
    }
    if (name === 'list_assets' && data) {
      return {
        kind: 'assets',
        total: Number(data.total || (Array.isArray(data.assets) ? data.assets.length : 0)),
        byStatus: data.assets_by_status || {},
      };
    }
    return null;
  }
  function statChip(label, value, tone) {
    return `<span class="run-stat tone-${tone || 'gray'}"><span>${esc(label)}</span><strong>${esc(String(value))}</strong></span>`;
  }
  function conclusionBadgeFor(c) {
    const cls = { '符合': 'badge-green', '部分符合': 'badge-yellow', '不符合': 'badge-red', '不适用': 'badge-gray' }[c] || 'badge-gray';
    return c ? `<span class="badge ${cls}">${esc(c)}</span>` : '';
  }
  function renderToolSummary(info) {
    if (!info) return '';
    if (info.kind === 'batch') {
      const done = info.succeeded + info.failed;
      const pct = info.total > 0 ? Math.min(100, Math.round(done / info.total * 100)) : 0;
      const conChips = Object.keys(info.conclusions || {}).map(k => {
        const tone = k === '符合' ? 'green' : (k === '部分符合' ? 'orange' : (k === '不符合' ? 'red' : 'gray'));
        return statChip(k, info.conclusions[k], tone);
      }).join('');
      const badge = info.failed > 0
        ? `<span class="badge badge-yellow">部分失败 ${info.failed}</span>`
        : (info.total === 0 ? '<span class="badge badge-green">无需生成</span>' : '<span class="badge badge-green">已完成</span>');
      return `<div class="summary-card summary-batch">
        <div class="summary-card-head"><span class="summary-title">批量生成测评记录</span>${badge}</div>
        <div class="run-stats">${statChip('总数', info.total, 'gray')}${statChip('已生成', info.succeeded, 'green')}${info.failed ? statChip('失败', info.failed, 'red') : ''}${conChips}</div>
        <div class="run-progress-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><i style="width:${pct}%"></i></div>
        ${info.message ? `<div class="summary-note">${esc(info.message)}</div>` : ''}
      </div>`;
    }
    if (info.kind === 'asset-run') {
      const pct = info.total > 0 ? Math.min(100, Math.round(info.completed / info.total * 100)) : 0;
      const statusText = ({ done: '已完成', failed: '执行失败', canceled: '已取消', running: '执行中' })[info.status] || info.status || '';
      const statusCls = info.status === 'done' ? 'badge-green' : (info.status === 'running' ? 'badge-blue' : 'badge-red');
      let html = `<div class="summary-card summary-asset">
        <div class="summary-card-head"><span class="summary-title">远程只读核查${info.assetName ? ' · ' + esc(info.assetName) : ''}</span><span class="summary-badges">${statusText ? `<span class="badge ${statusCls}">${esc(statusText)}</span>` : ''}${conclusionBadgeFor(info.conclusion)}${info.risk ? `<span class="badge badge-gray">风险 ${esc(info.risk)}</span>` : ''}</span></div>
        <div class="run-stats">${statChip('总数', info.total, 'gray')}${statChip('已完成', info.completed, 'blue')}${statChip('通过', info.passed, 'green')}${info.warnings ? statChip('警告', info.warnings, 'orange') : ''}${info.failed ? statChip('不符合', info.failed, 'red') : ''}${info.errors ? statChip('异常', info.errors, 'purple') : ''}${info.infoCount ? statChip('信息', info.infoCount, 'gray') : ''}</div>
        <div class="run-progress-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${pct}"><i style="width:${pct}%"></i></div>`;
      if (info.results && info.results.length) {
        const rows = info.results.map(r => {
          const [label, tone] = toolStatusMeta(r.status);
          return `<div class="check-result-row"><span class="check-result-title">${esc(r.title || r.check_id || '检查项')}</span><span class="run-stat tone-${tone}"><strong>${esc(label)}</strong></span>${r.summary ? `<span class="check-result-summary">${esc(r.summary)}</span>` : ''}</div>`;
        }).join('');
        html += `<details class="summary-details"><summary>核查详情（${info.results.length} 项）</summary><div class="check-result-list">${rows}</div></details>`;
      }
      html += '</div>';
      return html;
    }
    if (info.kind === 'record') {
      return `<div class="summary-card summary-record"><div class="summary-card-head"><span class="summary-title">${esc(info.title)}</span><span class="summary-badges">${conclusionBadgeFor(info.conclusion)}${info.risk ? `<span class="badge badge-gray">风险 ${esc(info.risk)}</span>` : ''}</span></div>${info.clause ? `<div class="summary-note">条款 ${esc(info.clause)}</div>` : ''}${info.analysis ? `<div class="summary-analysis">${esc(info.analysis)}</div>` : ''}</div>`;
    }
    if (info.kind === 'assets') {
      const order = ['未测评', '测评中', '符合', '部分符合', '不符合', '测评异常'];
      const chips = order.filter(k => info.byStatus[k]).map(k => {
        const tone = k === '符合' ? 'green' : (k === '部分符合' ? 'orange' : (k === '不符合' || k === '测评异常' ? 'red' : 'gray'));
        return statChip(k, info.byStatus[k], tone);
      }).join('');
      return `<div class="summary-card summary-assets"><div class="summary-card-head"><span class="summary-title">资产清单</span><span class="badge badge-gray">共 ${info.total} 台</span></div>${chips ? `<div class="run-stats">${chips}</div>` : ''}</div>`;
    }
    return '';
  }
  function buildVisibleSummaries(tools) {
    const kinds = new Set(['batch', 'asset-run', 'record']);
    return (tools || []).map(t => ({ tool: t, info: parseToolResult(t) }))
      .filter(x => x.info && kinds.has(x.info.kind))
      .slice(-3);
  }
  function toolHtml(t) {
    const status = t.result === undefined ? 'running' : (t.is_error ? 'err' : 'ok');
    const statusText = t.result === undefined ? '执行中…' : (t.is_error ? '失败' : '完成');
    let inputText = '';
    try { inputText = typeof t.input === 'string' ? t.input : JSON.stringify(t.input, null, 2); }
    catch (e) { inputText = String(t.input || ''); }
    const summary = t.result === undefined ? `<div class="tool-running"><span class="spinner"></span>执行中…</div>` : renderToolSummary(parseToolResult(t));
    const resultText = t.result === undefined ? '' : String(t.result || '');
    const inputBlock = inputText
      ? `<div class="raw-block"><div class="raw-block-head"><span>输入参数</span><button type="button" class="code-copy-btn" data-copy-code>复制</button></div><pre class="code-scroll">${esc(inputText)}</pre></div>`
      : '<div class="hint">无参数</div>';
    const resultBlock = t.result === undefined ? '' : `<div class="raw-block"><div class="raw-block-head"><span>原始结果</span><button type="button" class="code-copy-btn" data-copy-code>复制</button></div><pre class="code-scroll">${esc(resultText || '（无输出）')}</pre></div>`;
    return `<details class="tool-item"${t.result === undefined ? ' open' : ''}>
      <summary>
        <span class="tool-ico">T</span>
        <span class="tool-main"><span class="tool-name">${esc(t.name === 'Skill' && t.input && t.input.name ? '加载技能 · ' + t.input.name : toolLabel(t.name))}</span><span class="tool-raw-name">${esc(t.name || 'tool')}</span></span>
        <span class="tool-status ${status}">${statusText}</span>
      </summary>
      <div class="tool-body">
        ${summary || ''}
        <div class="tool-raw-wrap">
          <details class="raw-fold"><summary>输入参数</summary>${inputBlock}</details>
          ${resultBlock ? `<details class="raw-fold"><summary>原始结果</summary>${resultBlock}</details>` : ''}
        </div>
      </div>
    </details>`;
  }
  function parseProgressInfo(text) {
    const m = String(text || '').match(/(\d+)\s*\/\s*(\d+)/);
    if (!m) return null;
    const done = Number(m[1]);
    const total = Number(m[2]);
    if (!total || done > total) return null;
    return { done, total, pct: Math.max(0, Math.min(100, Math.round(done / total * 100))) };
  }
  function assistantHtml(msg, streaming = false) {
    const parts = [];
    const tools = msg.tools || [];
    const summaries = buildVisibleSummaries(tools);
    const agent = agentProfileFor(S.session);
    const agentLabel = agentName(agent) || '测评助手';
    if (summaries.length) {
      parts.push(`<div class="msg-summary-cards">${summaries.map(x => renderToolSummary(x.info)).join('')}</div>`);
    }
    if (msg.error) parts.push(`<div class="notice err msg-error">${esc(msg.error)}</div>`);
    if (msg.progress) {
      const pinfo = parseProgressInfo(msg.progress);
      parts.push(`<div class="run-progress-card">${streaming ? '<span class="spinner"></span>' : ''}<div class="run-progress-main"><div class="run-progress-text">${esc(msg.progress)}</div>${pinfo ? `<div class="run-progress-bar"><i style="width:${pinfo.pct}%"></i></div>` : ''}</div>${pinfo ? `<span class="run-progress-pct">${pinfo.pct}%</span>` : ''}</div>`);
    }
    if (msg.thinking || tools.length) {
      const open = streaming && !msg.content;
      const toolBadge = tools.length ? `<span class="badge badge-gray">${tools.length} 个工具调用</span>` : '';
      const thinkBadge = msg.thinking ? `<span class="badge badge-gray">思考过程</span>` : '';
      const runBadge = tools.some(t => t.result === undefined) ? `<span class="badge badge-blue">执行中</span>` : '';
      const body = [];
      if (msg.thinking) body.push(`<details class="thinking-box"><summary>思考过程</summary><div class="thinking-text">${esc(msg.thinking)}</div></details>`);
      if (tools.length) body.push(`<div class="tool-list">${tools.map(toolHtml).join('')}</div>`);
      parts.push(`<details class="msg-process"${open ? ' open' : ''}><summary><span class="process-title">执行过程</span>${toolBadge}${thinkBadge}${runBadge}</summary><div class="msg-process-body">${body.join('')}</div></details>`);
    }
    if (msg.content) {
      parts.push(`<div class="msg-answer md">${renderMarkdown(msg.content)}${streaming ? '<span class="cursor-blink"></span>' : ''}</div>`);
    } else if (streaming && !msg.progress && !tools.length) {
      parts.push(`<div class="loading-line"><span class="spinner"></span>正在思考并检索材料…</div>`);
    }
    if (!parts.length && !streaming) return '';
    const statusBadge = streaming
      ? '<span class="msg-status streaming">生成中</span>'
      : (msg.error && !msg.content ? '<span class="msg-status error">异常</span>' : '<span class="msg-status done">完成</span>');
    return `<div class="msg assistant" data-msg-status="${streaming ? 'streaming' : 'done'}">
      <div class="msg-meta"><span class="msg-avatar">${esc(Array.from(agentLabel)[0] || '助')}</span><span>${esc(agentLabel)}</span>${msg.usage ? `<span>· ${fmtNum((msg.usage.input_tokens || 0) + (msg.usage.output_tokens || 0))} tokens</span>` : ''}${statusBadge}</div>
      <div class="msg-bubble ${msg.error && !msg.content ? 'error' : ''}">${parts.join('')}</div>
    </div>`;
  }

  function renderMessages(scroll = true) {
    const els = currentEls();
    if (!els.messages) return;
    const msgs = S.messages || [];
    const empty = msgs.length === 0 && !S.current;
    if (empty) {
      const agent = agentProfileFor(S.session);
      const name = agentName(agent) || '综合测评智能体';
      const desc = agent && agent.description ? `与${name}对话：${agent.description}` : `与${name}对话：选择项目或标准，描述你要完成的测评任务。`;
      const prompts = (agent && Array.isArray(agent.quick_prompts) && agent.quick_prompts.length)
        ? agent.quick_prompts.filter(Boolean)
        : DEFAULT_QUICK_PROMPTS;
      els.messages.innerHTML = `<div class="chat-empty">
        <h3>${esc(name)}</h3>
        <p>${esc(desc)}</p>
        <div class="quick-prompts">
          ${prompts.map(q => `<button class="quick-prompt" data-prompt="${esc(q)}">${esc(q)}</button>`).join('')}
          <button class="quick-prompt" data-action="template">记录模板</button>
        </div>      </div>`;
      els.messages.querySelectorAll('.quick-prompt').forEach(btn => {
        btn.onclick = () => {
          if (btn.dataset.action === 'template') {
            if (App.openAssessmentTemplateModal) App.openAssessmentTemplateModal();
            return;
          }
          sendText(btn.dataset.prompt);
        };
      });
      return;
    }
    const html = [];
    for (const m of msgs) {
      if (m.role === 'user') {
        html.push(`<div class="msg user"><div class="msg-meta">你</div><div class="msg-bubble">${esc(m.content)}</div></div>`);
      } else if (m.role === 'notice') {
        html.push(`<div class="chat-notice">${esc(m.content)}</div>`);
      } else if (m.role === 'files') {
        html.push(filesMessageHtml(m));
      } else {
        const h = assistantHtml(m, false);
        if (h) html.push(h);
      }
    }
    if (S.current) html.push(assistantHtml(S.current, S.current.streaming));
    els.messages.innerHTML = html.join('');
    els.messages.querySelectorAll('[data-file-view]').forEach(btn => {
      btn.onclick = () => openFilePreview(btn.dataset.fileView);
    });
    if (scroll) {
      const nearBottom = els.messages.scrollHeight - els.messages.scrollTop - els.messages.clientHeight < 240;
      if (nearBottom || S.streaming) els.messages.scrollTop = els.messages.scrollHeight;
    }
  }

  function scheduleRender() {
    if (renderPending) return;
    renderPending = true;
    requestAnimationFrame(() => {
      renderPending = false;
      renderMessages(true);
    });
  }

  function applyEvent(cur, ev) {
    if (!cur || !ev) return;
    if (ev.type === 'text') { cur.content += ev.text || ''; }
    else if (ev.type === 'thinking') { cur.thinking += ev.text || ''; }
    else if (ev.type === 'tool_use') {
      cur.tools = cur.tools || [];
      cur.tools.push({ id: ev.tool_use_id || '', name: ev.name || 'tool', input: ev.input, result: undefined });
    } else if (ev.type === 'tool_result') {
      cur.tools = cur.tools || [];
      let t = cur.tools.find(x => x.id && x.id === ev.tool_use_id);
      if (!t) { t = { id: ev.tool_use_id || '', name: '工具结果', input: null }; cur.tools.push(t); }
      t.result = ev.preview || '';
      t.is_error = !!ev.is_error;
    } else if (ev.type === 'progress') {
      cur.progress = ev.text || '';
    } else if (ev.type === 'usage') {
      cur.usage = ev.usage;
    } else if (ev.type === 'error') {
      cur.error = ev.message || '请求失败';
    } else if (ev.type === 'done') {
      cur.streaming = false;
      cur.progress = '';
      if (ev.message) cur.error = ev.message;
      if (ev.usage) cur.usage = ev.usage;
    }
  }

  function buildAssistantFromEvents(events) {
    const cur = { role: 'assistant', content: '', thinking: '', tools: [], streaming: true };
    for (const ev of events || []) applyEvent(cur, ev);
    return cur;
  }

  function ensureAssistant() {
    if (!S.current) S.current = { role: 'assistant', content: '', thinking: '', tools: [], streaming: true };
    return S.current;
  }

  function handleStreamEvent(stream, ev) {
    if (!stream || stream.detached || activeStream !== stream) return;
    if (S.sessionId !== stream.sessionId) return;
    if (ev && ev.type === 'done') stream.sawDone = true;
    const cur = ensureAssistant();
    applyEvent(cur, ev);
    scheduleRender();
    if (ev && (ev.type === 'tool_use' || ev.type === 'tool_result' || ev.type === 'progress')) refreshGraphSoon();
  }

  async function streamSSEGet(url, onEvent, signal) {
    const res = await fetch(url, { method: 'GET', headers: { 'Accept': 'text/event-stream' }, signal });
    if (!res.ok) {
      const text = await res.text();
      let msg = `请求失败 (${res.status})`;
      try { const d = JSON.parse(text); msg = d.error || msg; } catch (e) { if (text) msg = text; }
      throw new Error(msg);
    }
    if (!res.body) throw new Error('浏览器不支持流式响应');
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = '';
    const handleBlock = block => {
      for (const line of block.split('\n')) {
        const t = line.trim();
        if (!t.startsWith('data:')) continue;
        const payload = t.slice(5).trim();
        if (!payload) continue;
        try { onEvent(JSON.parse(payload)); } catch (e) { /* ignore malformed event */ }
      }
    };
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let idx;
      while ((idx = buf.indexOf('\n\n')) >= 0) {
        const block = buf.slice(0, idx);
        buf = buf.slice(idx + 2);
        handleBlock(block);
      }
    }
    if (buf.trim()) handleBlock(buf);
  }

  function attachLiveStream(sessionId, since) {
    const controller = new AbortController();
    const stream = { sessionId, controller, detached: false, live: true, sawDone: false };
    activeStream = stream;
    S.controller = controller;
    stopRequested = false;
    (async () => {
      try {
        const url = `/api/sessions/${encodeURIComponent(sessionId)}/stream?since=${Number(since) || 0}`;
        await streamSSEGet(url, ev => handleStreamEvent(stream, ev), controller.signal);
        if (stream.detached || activeStream !== stream) return;
        activeStream = null;
        S.controller = null;
        if (S.sessionId === sessionId) {
          if (stopRequested) finishTurn('已停止生成');
          else await finishLiveTurn(sessionId);
        }
      } catch (err) {
        if (stream.detached || activeStream !== stream) return;
        activeStream = null;
        S.controller = null;
        if (S.sessionId !== sessionId) return;
        if (err && err.name === 'AbortError') {
          finishTurn('已停止生成');
        } else {
          await finishLiveTurn(sessionId);
        }
      }
    })();
  }

  async function finishLiveTurn(sessionId) {
    if (S.sessionId !== sessionId) return;
    if (stopRequested) { finishTurn('已停止生成'); return; }
    const cur = S.current;
    try {
      const data = await api('/api/sessions/' + encodeURIComponent(sessionId));
      if (S.sessionId !== sessionId) return;
      if (data.session) S.session = data.session;
      if (data.agent) S.agent = data.agent;
      if (data.project !== undefined) S.project = data.project || null;
      const stillBusy = !!(data.busy || data.live_busy);
      const liveEvents = Array.isArray(data.live_events) ? data.live_events : [];
      if (stillBusy && !stopRequested) {
        if (Array.isArray(data.messages)) S.messages = data.messages;
        S.current = buildAssistantFromEvents(liveEvents);
        S.busy = true;
        S.streaming = true;
        renderHeader();
        renderMessages(true);
        attachLiveStream(sessionId, liveEvents.length);
        return;
      }
      let hasCurrent = false;
      if (Array.isArray(data.messages) && cur) {
        let lastUser = -1;
        for (let i = data.messages.length - 1; i >= 0; i--) {
          if (data.messages[i] && data.messages[i].role === 'user') { lastUser = i; break; }
        }
        for (let i = lastUser + 1; i < data.messages.length; i++) {
          if (data.messages[i] && data.messages[i].role === 'assistant') { hasCurrent = true; break; }
        }
      }
      if (Array.isArray(data.messages)) S.messages = data.messages;
      if (cur && !hasCurrent) {
        cur.streaming = false;
        cur.progress = '';
        if (stopRequested && !cur.error) cur.error = '已停止生成';
        if (cur.content || cur.thinking || (cur.tools && cur.tools.length) || cur.error) {
          S.messages = S.messages.concat([cur]);
        }
      }
      S.current = null;
      S.busy = false;
      S.streaming = false;
      S.controller = null;
      stopRequested = false;
      renderHeader();
      renderMessages(true);
      loadSessions(false).catch(() => {});
      refreshGraphNow();
    } catch (err) {
      finishTurn(stopRequested ? '已停止生成' : '');
    }
  }

  async function selectSession(id) {
    if (!id) return;
    const switching = S.sessionId !== id;
    detachStream();
    if (switching) {
      S.current = null;
      S.busy = false;
      S.streaming = false;
      stopRequested = false;
    }
    S.sessionId = id;
    saveStoredSession(id);
    renderSessionList();
    try {
      const data = await api('/api/sessions/' + encodeURIComponent(id));
      if (S.sessionId !== id) return;
      S.session = data.session;
      S.agent = data.agent || null;
      S.project = data.project || null;
      S.messages = data.messages || [];
      const busy = !!(data.busy || data.live_busy);
      const liveEvents = Array.isArray(data.live_events) ? data.live_events : [];
      S.busy = busy;
      S.streaming = busy;
      S.current = busy ? buildAssistantFromEvents(liveEvents) : null;
      renderHeader();
      renderMessages(true);
      syncGraphAfterBindingChange(true);
      if (busy && S.sessionId === id) attachLiveStream(id, liveEvents.length);
    } catch (err) { toast(err.message, 'error'); }
  }

  function readFormList(val) {
    return String(val || '').split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  }

  async function openNewSessionModal() {
    await ensureRefs(true);
    const cfg = App.state.config || { providers: [], active_provider_id: '' };
    const stdOptions = standardOptionsHtml('');
    const provOptions = [`<option value="">使用全局默认模型</option>`].concat((cfg.providers || []).map(p => `<option value="${esc(p.id)}" ${p.id === cfg.active_provider_id ? 'selected' : ''}>${esc(p.name || p.model)}</option>`)).join('');
    const docs = App.state.evidence || [];
    const projects = App.state.projects || [];
    const projectMap = {};
    projects.forEach(p => { projectMap[p.id] = p; });
    const projectOptions = [`<option value="">不归属项目（临时测评）</option>`].concat(projects.map(p => `<option value="${esc(p.id)}">${esc(p.name)}${p.standard_name ? '（' + esc(p.standard_name) + '）' : ''}</option>`)).join('');
    const docsHtml = docs.length ? docs.map(d => `<label class="checkbox"><input type="checkbox" name="ns-doc" value="${esc(d.id)}"/> ${esc(d.name)}</label>`).join('') : `<div class="hint">材料库为空，可以先上传制度或技术材料。</div>`;
    openModal({
      title: '新建会话',
      wide: true,
      html: `
        <div class="field"><label>会话标题</label><input id="ns-title" type="text" placeholder="例如：等保三级数据安全测评" /></div>
        <div class="form-grid">
          <div class="field full"><label>智能体</label>${agentFieldHtml('ns-agent', 'general')}</div>
          <div class="field"><label>归属项目（可选）</label><select id="ns-project">${projectOptions}</select></div>
          <div class="field"><label>使用模型</label><select id="ns-provider">${provOptions}</select></div>
          <div class="field full"><label>绑定标准</label><select id="ns-standard">${stdOptions}</select></div>
          <div class="field full"><label>指定材料（可选，不选则检索全部材料）</label><div class="checkbox-grid" id="ns-docs">${docsHtml}</div></div>
        </div>
        <div class="hint">选择项目后会自动带入项目绑定的标准与材料，生成的测评记录将归入该项目。会话会保存完整上下文与工具调用记录。</div>`,
      footer: `<button class="btn" id="ns-cancel">取消</button><button class="btn btn-primary" id="ns-create">创建并开始对话</button>`,
      onMount(root) {
        $('#ns-cancel', root).onclick = () => closeModal();
        bindAgentHint(root, 'ns-agent');
        $('#ns-project', root).onchange = () => {
          const p = projectMap[$('#ns-project', root).value];
          if (!p) return;
          if (p.standard_id) $('#ns-standard', root).value = p.standard_id;
          const set = new Set(p.doc_ids || []);
          root.querySelectorAll('input[name=ns-doc]').forEach(x => { x.checked = set.has(x.value); });
        };
        $('#ns-create', root).onclick = async () => {
          const btn = $('#ns-create', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>创建中';
          try {
            const docIds = Array.from(root.querySelectorAll('input[name=ns-doc]:checked')).map(x => x.value);
            const data = await api('/api/sessions', { method: 'POST', body: {
              title: $('#ns-title', root).value.trim(),
              agent_id: $('#ns-agent', root).value || 'general',
              project_id: $('#ns-project', root).value,
              standard_id: $('#ns-standard', root).value,
              provider_id: $('#ns-provider', root).value,
              doc_ids: docIds,
            }});
            closeModal();
            S.sessionId = data.session.id;
            App.state.sessions.unshift(data.session);
            renderSessionList();
            await selectSession(data.session.id);
          } catch (err) {
            btn.disabled = false; btn.textContent = '创建并开始对话';
            toast(err.message, 'error');
          }
        };
      },
    });
  }

  async function openSessionSettings() {
    if (!S.session) return;
    await ensureRefs(true);
    const cfg = App.state.config || { providers: [], active_provider_id: '' };
    const sess = S.session;
    const stdOptions = standardOptionsHtml(sess.standard_id || '');
    const provOptions = [`<option value="">使用全局默认模型</option>`].concat((cfg.providers || []).map(p => `<option value="${esc(p.id)}" ${p.id === sess.provider_id ? 'selected' : ''}>${esc(p.name || p.model)}</option>`)).join('');
    const selectedDocs = new Set(sess.doc_ids || []);
    const projects = App.state.projects || [];
    const projectMap = {};
    projects.forEach(p => { projectMap[p.id] = p; });
    const projectOptions = [`<option value="">不归属项目（临时测评）</option>`].concat(projects.map(p => `<option value="${esc(p.id)}" ${p.id === sess.project_id ? 'selected' : ''}>${esc(p.name)}</option>`)).join('');
    const docsHtml = (App.state.evidence || []).map(d => `<label class="checkbox"><input type="checkbox" name="ss-doc" value="${esc(d.id)}" ${selectedDocs.has(d.id) ? 'checked' : ''}/> ${esc(d.name)}</label>`).join('') || `<div class="hint">材料库为空</div>`;
    openModal({
      title: '会话设置',
      wide: true,
      html: `
        <div class="field"><label>会话标题</label><input id="ss-title" type="text" value="${esc(sess.title || '')}" /></div>
        <div class="form-grid">
          <div class="field full"><label>智能体</label>${agentFieldHtml('ss-agent', currentAgentId() || 'general')}</div>
          <div class="field"><label>归属项目</label><select id="ss-project">${projectOptions}</select></div>
          <div class="field"><label>使用模型</label><select id="ss-provider">${provOptions}</select></div>
          <div class="field full"><label>绑定标准</label><select id="ss-standard">${stdOptions}</select></div>
          <div class="field full"><label>指定材料</label><div class="checkbox-grid" id="ss-docs">${docsHtml}</div></div>
        </div>
        <div class="hint">修改上下文、智能体或模型后，会话历史会保留；归属项目时会同步项目标准与材料，生成的记录归入该项目。</div>`,
      footer: `<button class="btn" id="ss-cancel">取消</button><button class="btn btn-primary" id="ss-save">保存设置</button>`,
      onMount(root) {
        $('#ss-cancel', root).onclick = () => closeModal();
        bindAgentHint(root, 'ss-agent');
        $('#ss-project', root).onchange = () => {
          const p = projectMap[$('#ss-project', root).value];
          if (!p) return;
          if (p.standard_id) $('#ss-standard', root).value = p.standard_id;
          const set = new Set(p.doc_ids || []);
          root.querySelectorAll('input[name=ss-doc]').forEach(x => { x.checked = set.has(x.value); });
        };
        $('#ss-save', root).onclick = async () => {
          const btn = $('#ss-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            const docIds = Array.from(root.querySelectorAll('input[name=ss-doc]:checked')).map(x => x.value);
            await api('/api/sessions/' + encodeURIComponent(S.sessionId), { method: 'PATCH', body: {
              title: $('#ss-title', root).value.trim(),
              agent_id: $('#ss-agent', root).value || 'general',
              project_id: $('#ss-project', root).value,
              standard_id: $('#ss-standard', root).value,
              provider_id: $('#ss-provider', root).value,
              doc_ids: docIds,
            }});
            closeModal();
            toast('会话设置已更新', 'success');
            await loadSessions(false);
            await selectSession(S.sessionId);
          } catch (err) {
            btn.disabled = false; btn.textContent = '保存设置';
            toast(err.message, 'error');
          }
        };
      },
    });
  }

  async function createDefaultSession(standardId, agentId) {
    const body = { title: '新会话' };
    if (standardId === undefined) {
      const sel = currentEls().stdSelect;
      standardId = (sel && sel.value) || '';
    }
    if (standardId) body.standard_id = standardId;
    if (agentId === undefined) {
      const aSel = currentEls().agentSelect;
      agentId = (aSel && aSel.value) || currentAgentId() || '';
    }
    body.agent_id = agentId || 'general';
    const data = await api('/api/sessions', { method: 'POST', body });
    S.sessionId = data.session.id;
    saveStoredSession(S.sessionId);
    S.session = data.session;
    S.agent = data.agent || null;
    S.messages = [];
    S.current = null;
    App.state.sessions.unshift(data.session);
    renderSessionList();
    renderHeader();
    renderMessages(true);
    return data.session;
  }

  let uploading = false;

  function setUploadingState(on) {
    const btn = currentEls().uploadBtn;
    if (!btn) return;
    btn.disabled = !!on;
    btn.classList.toggle('uploading', !!on);
    if (on) btn.innerHTML = `<span class="spinner"></span><span>上传中…</span>`;
    else btn.innerHTML = `${UPLOAD_ICON}<span>上传材料</span>`;
  }

  async function uploadChatFiles(files) {
    files = Array.from(files || []);
    if (!files.length || uploading) return;
    if (S.busy) { toast('当前会话正在生成，请先停止或稍候', 'info'); return; }
    if (!S.sessionId || !S.session || !S.session.project_id) {
      toast('会话未绑定项目，请先选择项目后再上传材料', 'info');
      const input = currentEls().fileInput;
      if (input) input.value = '';
      return;
    }
    uploading = true;
    setUploadingState(true);
    try {
      const fd = new FormData();
      for (const f of files) fd.append('files', f);
      const data = await api('/api/sessions/' + encodeURIComponent(S.sessionId) + '/upload', { method: 'POST', body: fd });
      if (data && data.session) S.session = data.session;
      if (data && data.project) {
        S.project = data.project;
        const idx = (App.state.projects || []).findIndex(p => p.id === data.project.id);
        if (idx >= 0) App.state.projects[idx] = data.project; else (App.state.projects = App.state.projects || []).push(data.project);
        S.session.project_id = data.project.id;
      }
      const uploaded = (data && data.uploaded) || [];
      if (S.session && uploaded.length) {
        const ids = new Set(S.session.doc_ids || []);
        for (const u of uploaded) if (u && u.id) ids.add(u.id);
        S.session.doc_ids = Array.from(ids);
      }
      // Refresh evidence list so cards and file pickers show metadata of newly bound documents.
      try {
        const ev = await api('/api/evidence');
        App.state.evidence = ev.documents || [];
      } catch (e) { /* non-fatal */ }
      if (uploaded.length) {
        S.messages.push({ role: 'files', files: uploaded, content: '' });
        toast(`已上传并绑定 ${uploaded.length} 份材料`, 'success');
      }
      renderHeader();
      renderMaterials();
      renderMessages(true);
      renderSessionList();
      refreshGraphSoon(100);
      if (data && data.errors && data.errors.length) {
        const msg = data.errors.map(e => `${e.filename}: ${e.error}`).join('；');
        toast(`部分文件失败：${msg}`, 'error', 8000);
      }
    } catch (err) {
      toast(err.message || String(err), 'error', 7000);
    } finally {
      uploading = false;
      setUploadingState(false);
      const input = currentEls().fileInput;
      if (input) input.value = '';
    }
  }

  function bindChatDropzone() {
    const panel = currentEls().panel;
    const overlay = currentEls().overlay;
    if (!panel) return;
    let depth = 0;
    const isFileDrag = e => {
      const dt = e.dataTransfer;
      if (!dt) return false;
      const types = dt.types ? Array.from(dt.types) : [];
      if (types.includes('Files')) return true;
      return !!(dt.files && dt.files.length);
    };
    const onChat = () => App.state.route === 'chat' && panel.isConnected;
    const activate = () => { if (overlay) overlay.classList.add('active'); };
    const deactivate = () => { depth = 0; if (overlay) overlay.classList.remove('active'); };
    panel.addEventListener('dragenter', e => {
      if (!onChat() || !isFileDrag(e)) return;
      e.preventDefault();
      depth++;
      activate();
    });
    panel.addEventListener('dragover', e => {
      if (!onChat() || !isFileDrag(e)) return;
      e.preventDefault();
      if (e.dataTransfer) { try { e.dataTransfer.dropEffect = 'copy'; } catch (err) { /* ignore */ } }
      if (depth > 0) activate();
    });
    panel.addEventListener('dragleave', e => {
      if (!onChat() || !isFileDrag(e)) return;
      e.preventDefault();
      depth--;
      if (depth <= 0) deactivate();
    });
    panel.addEventListener('drop', e => {
      if (!onChat()) return;
      e.preventDefault();
      e.stopPropagation();
      deactivate();
      const files = Array.from((e.dataTransfer && e.dataTransfer.files) || []);
      if (files.length) uploadChatFiles(files);
    });
  }

  async function changeStandard(value) {
    const sel = currentEls().stdSelect;
    const prev = (S.session && S.session.standard_id) || '';
    if (S.busy) {
      toast('当前会话正在生成，请先停止或稍候', 'info');
      if (sel) sel.value = prev;
      return;
    }
    if (S.sessionId) {
      try {
        if (sel) sel.disabled = true;
        const data = await api('/api/sessions/' + encodeURIComponent(S.sessionId), { method: 'PATCH', body: { standard_id: value } });
        if (data && data.session) {
          S.session = data.session;
          if (S.project && S.project.id === S.session.project_id) S.project.standard_id = S.session.standard_id;
        } else if (S.session) {
          S.session.standard_id = value;
        }
        renderHeader();
        renderSessionList();
        toast('已切换测评标准', 'success');
        syncGraphAfterBindingChange(true);
        await loadSessions(false).catch(() => {});
      } catch (err) {
        if (sel) sel.value = prev;
        toast(err.message || String(err), 'error');
      } finally {
        if (sel) { sel.disabled = false; renderHeader(); }
      }
      return;
    }
    if (!value) {
      if (sel) sel.value = '';
      return;
    }
    try {
      if (sel) sel.disabled = true;
      await createDefaultSession(value);
      toast('已切换测评标准', 'success');
      syncGraphAfterBindingChange(true);
    } catch (err) {
      if (sel) sel.value = '';
      toast(err.message || String(err), 'error');
    } finally {
      if (sel) { sel.disabled = false; renderHeader(); }
    }
  }

  function finishTurn(errMsg) {
    const cur = S.current;
    if (cur) {
      cur.streaming = false;
      cur.progress = '';
      if (errMsg && !cur.error) cur.error = errMsg;
      if (cur.content || cur.thinking || (cur.tools && cur.tools.length) || cur.error) {
        S.messages.push(cur);
      }
    }
    S.current = null;
    S.busy = false;
    S.streaming = false;
    S.controller = null;
    stopRequested = false;
    renderHeader();
    renderMessages(true);
    loadSessions(false).catch(() => {});
    refreshGraphNow();
  }

  async function sendText(text) {
    text = String(text || '').trim();
    if (!text || S.busy) return;
    let stream = null;
    try {
      if (!S.sessionId) await createDefaultSession();
      const sessionId = S.sessionId;
      saveStoredSession(sessionId);
      const els = currentEls();
      if (els.input) els.input.value = '';
      autoResize();
      S.messages.push({ role: 'user', content: text });
      S.current = { role: 'assistant', content: '', thinking: '', tools: [], streaming: true };
      S.busy = true;
      S.streaming = true;
      stopRequested = false;
      const controller = new AbortController();
      stream = { sessionId, controller, detached: false, live: false, sawDone: false };
      activeStream = stream;
      S.controller = controller;
      renderHeader();
      renderMessages(true);

      await streamSSE(`/api/sessions/${encodeURIComponent(sessionId)}/chat`, { message: text }, ev => handleStreamEvent(stream, ev), controller.signal);
      if (stream.detached || activeStream !== stream) return;
      activeStream = null;
      S.controller = null;
      finishTurn(stopRequested ? '已停止生成' : '');
    } catch (err) {
      if (stream && (stream.detached || activeStream !== stream || S.sessionId !== stream.sessionId)) return;
      activeStream = null;
      S.controller = null;
      if (err && err.name === 'AbortError') {
        finishTurn('已停止生成');
      } else {
        toast(err.message || String(err), 'error');
        finishTurn(err.message || String(err));
      }
    }
  }

  function autoResize() {
    const input = document.getElementById('chat-input');
    if (!input) return;
    input.style.height = 'auto';
    input.style.height = Math.min(input.scrollHeight, 160) + 'px';
  }

  App.startChatAssessment = async function ({ projectId, assetIds, title, prompt } = {}) {
    projectId = String(projectId || '').trim();
    if (!projectId) throw new Error('请先选择测评项目');
    const ids = Array.from(new Set((assetIds || []).filter(Boolean).map(x => String(x))));
    await ensureAgentsLoaded();
    const agentId = agentList().some(a => a.id === 'asset-checker') ? 'asset-checker' : 'general';
    const body = { project_id: projectId, title: title || '资产测评', agent_id: agentId };
    if (ids.length === 1) body.asset_id = ids[0];
    const data = await api('/api/sessions', { method: 'POST', body });
    const session = data && data.session;
    if (!session || !session.id) throw new Error('创建测评会话失败');
    App.state.sessions = App.state.sessions || [];
    if (!App.state.sessions.some(s => s.id === session.id)) App.state.sessions.unshift(session);
    S.agent = data.agent || null;
    S.pendingStart = { sessionId: session.id, prompt: String(prompt || '') };
    S.graphOpen = false;
    if (location.hash === '#/chat') App.route();
    else location.hash = '#/chat';
    return session;
  };

  App.pages.chat = async function (view) {
    detachStream();
    S.current = null;
    S.busy = false;
    S.streaming = false;
    stopRequested = false;
    if (graphPanel) {
      if (graphRefreshTimer) { clearTimeout(graphRefreshTimer); graphRefreshTimer = null; }
      try { graphPanel.destroy(); } catch (e) { /* ignore */ }
      graphPanel = null;
    }
    S.graphOpen = false;
    view.innerHTML = `
      <div class="chat-layout">
        <section class="card session-panel">
          <div class="session-panel-head">
            <div><div class="card-title">会话</div></div>
            <button class="btn btn-primary btn-sm" id="new-session">+ 新建</button>
          </div>
          <div class="session-list" id="session-list"></div>
        </section>
        <section class="card chat-panel" id="chat-panel">
          <div class="chat-head">
            <div class="chat-head-row">
              <div class="chat-title-wrap">
                <span class="chat-title" id="chat-title">AI 助手</span>
                <span class="chat-run-state hidden" id="chat-run-state"><span class="spinner"></span><span>生成中</span></span>
              </div>
              <div class="chat-head-actions" role="toolbar" aria-label="对话操作">
                <button class="btn btn-ghost btn-sm" id="session-settings" type="button">会话设置</button>
                <button class="btn btn-ghost btn-sm" id="chat-graph-toggle" type="button" title="查看会话合规视图" aria-pressed="false">合规视图</button>
                <button class="btn btn-ghost btn-sm" id="chat-template-btn" title="查看测评记录模板" type="button">模板</button>
              </div>
            </div>
            <div class="chat-config-bar">
              <label class="chat-config-field chat-config-agent"><span>智能体</span><select id="chat-agent-select" class="chat-agent-select" title="选择智能体"></select></label>
              <label class="chat-config-field chat-config-standard"><span>标准</span><select id="chat-standard-select" class="chat-standard-select" title="选择测评标准"></select></label>
              <div class="chat-chips" id="chat-chips"></div>
            </div>
          </div>
          <div class="chat-materials hidden" id="chat-materials"></div>
          <div class="chat-messages" id="chat-messages"></div>
          <div class="composer">
            <div class="composer-box">
              <button class="btn btn-ghost btn-sm chat-upload-btn" id="chat-upload-btn" title="上传制度/技术材料">${UPLOAD_ICON}<span>上传材料</span></button>
              <input id="chat-file" type="file" multiple accept=".pdf,.docx,.xlsx,.pptx,.txt,.md,.csv,.json,.html" class="hidden">
              <textarea id="chat-input" rows="1" placeholder="输入任务或问题…"></textarea>
              <div class="composer-actions">
                <button class="btn btn-primary chat-send-btn" id="chat-send">发送</button>
                <button class="btn btn-danger chat-stop-btn hidden" id="chat-stop-composer" type="button"><span class="stop-square" aria-hidden="true"></span>停止</button>
              </div>
            </div>
            <div class="composer-hint"><span>Enter 发送 · Shift+Enter 换行</span><span class="composer-state-hint" id="composer-state-hint"></span></div>
          </div>
          <div class="chat-drop-overlay" id="chat-drop-overlay">松开鼠标上传材料到当前会话</div>
        </section>
        <div class="graph-resizer hidden" id="graph-resizer" role="separator" aria-orientation="vertical" title="拖动调整视图宽度（双击重置）"></div>
        <aside class="card chat-graph-panel hidden" id="chat-graph-panel">
          <div class="chat-graph-head">
            <div class="chat-graph-title-wrap"><div class="chat-graph-title">合规视图</div><div class="chat-graph-sub" id="chat-graph-sub"></div></div>
            <div class="chat-graph-actions">
              <button class="btn btn-ghost btn-sm" id="chat-graph-expand" type="button" title="全屏查看合规视图">全屏</button>
              <button class="btn btn-ghost btn-sm" id="chat-graph-close" type="button" title="收起视图">收起</button>
            </div>
          </div>
          <div class="chat-graph-body" id="chat-graph-body"></div>
        </aside>
      </div>`;    const els = currentEls();
    $('#new-session', view).onclick = openNewSessionModal;
    $('#session-settings', view).onclick = openSessionSettings;
    els.send.onclick = () => sendText(els.input.value);
    els.input.addEventListener('input', autoResize);
    els.input.addEventListener('keydown', e => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendText(els.input.value); }
    });
    const onStop = async () => {
      if (!S.sessionId) return;
      const sid = S.sessionId;
      stopRequested = true;
      if (stopComposer) stopComposer.disabled = true;
      if (S.controller) S.controller.abort();
      try { await api(`/api/sessions/${encodeURIComponent(sid)}/stop`, { method: 'POST' }); } catch (e) { /* ignore */ }
      refreshGraphSoon(600);
    };
    if (els.stop) els.stop.onclick = onStop;
    const stopComposer = document.getElementById('chat-stop-composer');
    if (stopComposer) stopComposer.onclick = onStop;
    initGraphResizer();
    if (els.stdSelect) els.stdSelect.onchange = () => changeStandard(els.stdSelect.value);
    if (els.agentSelect) els.agentSelect.onchange = () => changeAgent(els.agentSelect.value);
    if (els.graphToggle) els.graphToggle.onclick = () => {
      if (!hasGraphBinding(S.session)) { toast('当前会话未绑定项目或标准，无法查看合规视图', 'info'); return; }
      openGraphPanel(!S.graphOpen, { force: !S.graphOpen, fit: !S.graphOpen });
    };
    const graphClose = document.getElementById('chat-graph-close');
    if (graphClose) graphClose.onclick = () => openGraphPanel(false);
    const graphExpand = document.getElementById('chat-graph-expand');
    if (graphExpand) graphExpand.onclick = openGraphModal;
    if (els.uploadBtn) els.uploadBtn.onclick = () => {
      if (!S.sessionId || !S.session || !S.session.project_id) { toast('会话未绑定项目，请先选择项目后再上传材料', 'info'); return; }
      if (!uploading && els.fileInput) els.fileInput.click();
    };
    if (els.fileInput) els.fileInput.onchange = () => {
      const files = Array.from(els.fileInput.files || []);
      if (files.length) uploadChatFiles(files);
      else els.fileInput.value = '';
    };
    if (els.templateBtn) els.templateBtn.onclick = () => { if (App.openAssessmentTemplateModal) App.openAssessmentTemplateModal(); };
    bindChatDropzone();
    await ensureRefs();
    await refreshContextRefs();
    populateStandardSelect();
    const pending = S.pendingStart;
    S.pendingStart = null;
    try {
      if (pending && pending.sessionId) {
        S.sessionId = pending.sessionId;
        saveStoredSession(pending.sessionId);
        await loadSessions(false);
        await selectSession(pending.sessionId);
        if (!S.session) { toast('测评会话加载失败', 'error'); return; }
        syncGraphChrome();
        if (pending.prompt) sendText(pending.prompt);
      } else {
        const before = S.sessionId;
        await loadSessions(true);
        if (before && S.sessionId === before) {
          await selectSession(S.sessionId);
        } else if (S.sessionId) {
          syncGraphChrome();
        } else {
          renderHeader();
          renderMessages();
          if (graphPanel) graphPanel.setSession(null);
        }
      }
    } catch (err) { toast(err.message, 'error'); }
  };
})();
