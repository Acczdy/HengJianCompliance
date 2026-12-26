/* Agents page: built-in and custom agent profiles */
(function () {
  const DEFAULT_STANDARD_TYPES = ['国家标准', '行业标准', '法律法规', '自定义标准'];
  const ICON_SVG = {
    compass: '<circle cx="12" cy="12" r="9"/><path d="m15.5 8.5-2 5-5 2 2-5z"/>',
    'shield-check': '<path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z"/><path d="m9 12 2 2 4-4"/>',
    'database-lock': '<ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v5c0 1.7 3.1 3 7 3s7-1.3 7-3V6"/><rect x="8" y="14" width="8" height="6" rx="1.5"/><path d="M10 14v-1.5a2 2 0 0 1 4 0V14"/>',
    'file-text': '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5"/>',
    server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/>',
    radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l5-5"/><circle cx="12" cy="12" r="1.2" fill="currentColor" stroke="none"/>',
    lock: '<rect x="5" y="10" width="14" height="10" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/><path d="M12 14v2"/>',
    scale: '<path d="M12 4v16M6 20h12M5 8h14"/><path d="M7 8l-2.5 5h5zM17 8l-2.5 5h5z"/><circle cx="12" cy="4" r="1.2" fill="currentColor" stroke="none"/>',
    layers: '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 12 9 5 9-5"/><path d="m3 16 9 5 9-5"/>',
    bot: '<rect x="4" y="7" width="16" height="12" rx="3"/><path d="M12 3v4M9 12.5h.01M15 12.5h.01M9 16h6"/>',
  };
  const ICON_KEYS = Object.keys(ICON_SVG);
  const AGENT_DEFAULT_ICON = { general: 'compass', djbh: 'shield-check', 'data-security': 'database-lock', 'legal-compliance': 'scale', 'data-governance': 'layers', 'report-writer': 'file-text', 'asset-checker': 'server' };
  const AGENT_TONE = { general: 'blue', djbh: 'green', 'data-security': 'amber', 'legal-compliance': 'purple', 'data-governance': 'teal', 'report-writer': 'purple', 'asset-checker': 'teal' };
  const S = { agents: [], skills: [], mcp: [], loading: false };

  function standardTypes() {
    return (typeof STANDARD_TYPES !== 'undefined' && STANDARD_TYPES.length) ? STANDARD_TYPES : DEFAULT_STANDARD_TYPES;
  }

  function agentList() {
    return App.state.agents || [];
  }

  function iconKeyOf(agent) {
    const key = agent && agent.icon;
    if (key && ICON_SVG[key]) return key;
    if (agent && AGENT_DEFAULT_ICON[agent.id]) return AGENT_DEFAULT_ICON[agent.id];
    return 'bot';
  }

  function iconSvg(key) {
    return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICON_SVG[key] || ICON_SVG.bot}</svg>`;
  }

  function iconHtml(agent, cls) {
    const key = iconKeyOf(agent);
    const tone = (agent && AGENT_TONE[agent.id]) || 'slate';
    return `<span class="agent-icon tone-${tone}${cls ? ' ' + cls : ''}">${iconSvg(key)}</span>`;
  }

  function parseListText(text) {
    return String(text || '').split(/[\r\n,，]+/).map(x => x.trim()).filter(Boolean);
  }
  function linesText(text) {
    return String(text || '').split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  }
  function unique(list) {
    const out = [];
    for (const item of list || []) if (item && out.indexOf(item) < 0) out.push(item);
    return out;
  }

  async function loadData() {
    const [ag, sk, mc] = await Promise.all([
      api('/api/agents'),
      api('/api/skills').catch(() => ({ skills: App.state.skills || [] })),
      api('/api/mcp').catch(() => ({ servers: App.state.mcp || [] })),
    ]);
    S.agents = (ag && ag.agents) || [];
    App.state.agents = S.agents;
    S.skills = (sk && sk.skills) || [];
    App.state.skills = S.skills;
    S.mcp = (mc && mc.servers) || [];
    App.state.mcp = S.mcp;
  }

  function render() {
    const grid = document.getElementById('agent-grid');
    if (!grid) return;
    const agents = agentList();
    if (!agents.length) {
      grid.innerHTML = `<div class="agent-empty"><div class="empty"><h3>还没有智能体</h3><button class="btn btn-primary" id="agents-empty-add" data-perm="agents_manage">+ 新建智能体</button></div></div>`;
      const add = document.getElementById('agents-empty-add');
      if (add) add.onclick = () => openAgentModal(null, 'create');
      return;
    }
    grid.innerHTML = agents.map(a => {
      const skills = a.skill_ids || [];
      const mcps = a.mcp_servers || [];
      const stds = a.standard_types || [];
      const summary = [`技能 ${skills.length}`, `MCP ${mcps.length}`, `标准 ${stds.length}`].join(' · ');
      return `<article class="agent-card" data-agent-id="${esc(a.id)}" tabindex="0" role="button" aria-label="查看 ${esc(a.name || a.id)} 详情">
        <div class="agent-card-head">
          ${iconHtml(a)}
          <div class="agent-info">
            <div class="agent-name">${esc(a.name || a.id)}<span class="badge ${a.builtin ? 'badge-gray' : 'badge-green'} agent-badge">${a.builtin ? (a.overridden ? '内置 · 已定制' : '内置') : '自定义'}</span></div>
            <div class="agent-id">${esc(a.id)}</div>
          </div>
          <span class="agent-arrow" aria-hidden="true">›</span>
        </div>
        <div class="agent-desc">${esc(a.description || '')}</div>
        <div class="agent-summary">${esc(summary)}</div>
      </article>`;
    }).join('');
    grid.querySelectorAll('.agent-card').forEach(card => {
      const agent = agents.find(a => a.id === card.dataset.agentId);
      card.onclick = () => openAgentDetail(agent);
      card.onkeydown = e => {
        if (e.key !== 'Enter' && e.key !== ' ') return;
        e.preventDefault();
        openAgentDetail(agent);
      };
    });
  }

  function detailTagList(list, empty) {
    if (!list || !list.length) return `<span class="muted">${esc(empty || '无')}</span>`;
    return list.map(x => `<span class="badge badge-gray agent-tag">${esc(x)}</span>`).join('');
  }

  function openAgentDetail(agent) {
    if (!agent) return;
    const skills = agent.skill_ids || [];
    const mcps = agent.mcp_servers || [];
    const stds = agent.standard_types || [];
    const prompts = agent.quick_prompts || [];
    const isBuiltin = !!agent.builtin;
    openModal({
      title: '智能体详情',
      wide: true,
      html: `
        <div class="agent-detail">
          <div class="agent-detail-head">
            ${iconHtml(agent, 'lg')}
            <div class="agent-detail-main">
              <div class="agent-detail-name">${esc(agent.name || agent.id)}<span class="badge ${isBuiltin ? 'badge-gray' : 'badge-green'} agent-badge">${isBuiltin ? (agent.overridden ? '内置 · 已定制' : '内置') : '自定义'}</span></div>
              <div class="agent-detail-id">${esc(agent.id)}</div>
              <p class="agent-detail-desc">${esc(agent.description || '')}</p>
            </div>
          </div>
          <div class="agent-detail-section">
            <h4>角色提示词</h4>
            <div class="agent-detail-prompt">${esc(agent.role_prompt || '')}</div>
          </div>
          <div class="agent-detail-grid">
            <div class="agent-detail-section"><h4>关联技能</h4><div class="agent-detail-tags">${detailTagList(skills, '未关联技能')}</div></div>
            <div class="agent-detail-section"><h4>MCP 服务</h4><div class="agent-detail-tags">${detailTagList(mcps, '未关联 MCP')}</div></div>
            <div class="agent-detail-section"><h4>适用标准</h4><div class="agent-detail-tags">${detailTagList(stds, '全部标准')}</div></div>
            <div class="agent-detail-section"><h4>快捷指令</h4>${prompts.length ? `<ul class="agent-detail-prompts">${prompts.map(p => `<li>${esc(p)}</li>`).join('')}</ul>` : '<span class="muted">无</span>'}</div>
          </div>
        </div>`,
      footer: `<div class="left flex gap-8">
          <button class="btn btn-primary" id="ad-start" type="button">开始对话</button>
          ${App.hasPerm('agents_manage') ? '<button class="btn" id="ad-copy" type="button" data-perm="agents_manage">复制</button>' : ''}
          ${App.hasPerm('agents_manage') ? '<button class="btn" id="ad-edit" type="button" data-perm="agents_manage">编辑</button>' : ''}
          ${(!isBuiltin && App.hasPerm('agents_manage')) ? '<button class="btn danger-text" id="ad-delete" type="button" data-perm="agents_manage">删除</button>' : ''}
          ${(isBuiltin && agent.overridden && App.hasPerm('agents_manage')) ? '<button class="btn danger-text" id="ad-reset" type="button" data-perm="agents_manage">恢复默认</button>' : ''}
        </div>
        <button class="btn" id="ad-close" type="button">关闭</button>`,
      onMount(root) {
        $('#ad-close', root).onclick = () => closeModal();
        $('#ad-start', root).onclick = () => { closeModal(); startChat(agent); };
        const copyBtn = $('#ad-copy', root);
        if (copyBtn) copyBtn.onclick = () => { closeModal(); openAgentModal(agent, 'copy'); };
        const editBtn = $('#ad-edit', root);
        if (editBtn) editBtn.onclick = () => { closeModal(); openAgentModal(agent, 'edit'); };
        const delBtn = $('#ad-delete', root);
        if (delBtn) delBtn.onclick = () => { closeModal(); deleteAgent(agent); };
        const resetBtn = $('#ad-reset', root);
        if (resetBtn) resetBtn.onclick = () => { closeModal(); resetBuiltinAgent(agent); };
      },
    });
  }

  function skillOptionsHtml(selected) {
    const names = unique((S.skills || []).map(s => s.name).filter(Boolean).concat(Array.from(selected)));
    if (!names.length) return `<div class="hint">暂无可用技能，可先在“技能”页创建。</div>`;
    const descMap = {};
    (S.skills || []).forEach(s => { if (s && s.name) descMap[s.name] = s.description || ''; });
    return names.map(n => `<label class="checkbox" title="${esc(descMap[n] || n)}"><input type="checkbox" name="ag-skill" value="${esc(n)}" ${selected.has(n) ? 'checked' : ''}/> ${esc(n)}</label>`).join('');
  }

  function mcpOptionsHtml(selected) {
    const names = unique((S.mcp || []).map(s => s.name).filter(Boolean).concat(Array.from(selected)));
    if (!names.length) return `<div class="hint">暂无已配置的 MCP 服务，可在下方输入服务名称。</div>`;
    return names.map(n => `<label class="checkbox"><input type="checkbox" name="ag-mcp" value="${esc(n)}" ${selected.has(n) ? 'checked' : ''}/> ${esc(n)}</label>`).join('');
  }

  function openAgentModal(source, mode) {
    const editing = mode === 'edit' && !!source;
    const base = source || {};
    let selectedIcon = iconKeyOf(base);
    const selectedSkills = new Set(base.skill_ids || []);
    const selectedMcp = new Set(base.mcp_servers || []);
    const selectedStd = new Set(base.standard_types || []);
    const stds = standardTypes();
    const stdHtml = stds.map(t => `<label class="checkbox"><input type="checkbox" name="ag-std" value="${esc(t)}" ${selectedStd.has(t) ? 'checked' : ''}/> ${esc(t)}</label>`).join('');
    const title = editing ? '编辑智能体' : (mode === 'copy' ? '复制智能体' : '新建智能体');
    const iconPicker = ICON_KEYS.map(k => `<button type="button" class="agent-icon-option${k === selectedIcon ? ' active' : ''}" data-icon="${k}" aria-label="${k}" title="${k}">${iconSvg(k)}</button>`).join('');
    openModal({
      title,
      wide: true,
      html: `
        <div class="form-grid">
          <div class="field"><label>名称 <span class="req">*</span></label><input id="ag-name" type="text" value="${esc(base.name || '')}" placeholder="例如：等保测评助手" /></div>
          <div class="field"><label>图标</label><div class="agent-icon-picker" id="ag-icons">${iconPicker}</div></div>
          <div class="field full"><label>描述</label><textarea id="ag-desc" rows="2" placeholder="说明该智能体的定位与适用场景">${esc(base.description || '')}</textarea></div>
          <div class="field full"><label>角色提示词 <span class="req">*</span></label><textarea id="ag-role" rows="8" placeholder="描述角色定位、工作方式与输出要求…">${esc(base.role_prompt || '')}</textarea></div>
          <div class="field full"><label>关联技能</label><div class="checkbox-grid" id="ag-skills">${skillOptionsHtml(selectedSkills)}</div></div>
          <div class="field full"><label>关联 MCP 服务</label><div class="checkbox-grid" id="ag-mcp">${mcpOptionsHtml(selectedMcp)}</div>
            <input id="ag-mcp-extra" type="text" style="margin-top:6px" placeholder="其他 MCP 服务名称（逗号分隔，可留空）" /></div>
          <div class="field full"><label>适用标准类型</label><div class="checkbox-grid" id="ag-stds">${stdHtml}</div></div>
          <div class="field full"><label>快捷指令（每行一条）</label><textarea id="ag-quick" rows="4" placeholder="例如：&#10;解析当前标准指标&#10;生成测评记录" >${esc((base.quick_prompts || []).join('\n'))}</textarea></div>
        </div>
        <div class="hint">内置智能体可编辑（保存为本地定制覆盖，可恢复默认）；技能与 MCP 服务将在对话时随系统提示加载。</div>`,
      footer: `<button class="btn" id="ag-cancel">取消</button><button class="btn btn-primary" id="ag-save">${editing ? '保存修改' : '创建智能体'}</button>`,
      onMount(root) {
        root.querySelectorAll('.agent-icon-option').forEach(btn => {
          btn.onclick = () => {
            selectedIcon = btn.dataset.icon;
            root.querySelectorAll('.agent-icon-option').forEach(b => b.classList.toggle('active', b === btn));
          };
        });
        $('#ag-cancel', root).onclick = () => closeModal();
        $('#ag-save', root).onclick = async () => {
          const btn = $('#ag-save', root);
          const name = $('#ag-name', root).value.trim();
          if (!name) { toast('请输入智能体名称', 'error'); return; }
          const rolePrompt = $('#ag-role', root).value.trim();
          const skillIds = Array.from(root.querySelectorAll('input[name=ag-skill]:checked')).map(x => x.value);
          const mcpChecked = Array.from(root.querySelectorAll('input[name=ag-mcp]:checked')).map(x => x.value);
          const mcpExtra = parseListText($('#ag-mcp-extra', root).value);
          const stdTypes = Array.from(root.querySelectorAll('input[name=ag-std]:checked')).map(x => x.value);
          const quickPrompts = linesText($('#ag-quick', root).value);
          const body = {
            name,
            icon: selectedIcon,
            description: $('#ag-desc', root).value.trim(),
            role_prompt: rolePrompt,
            skill_ids: unique(skillIds),
            mcp_servers: unique(mcpChecked.concat(mcpExtra)),
            standard_types: unique(stdTypes),
            quick_prompts: quickPrompts,
          };
          btn.disabled = true;
          btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            if (editing) {
              await api('/api/agents/' + encodeURIComponent(source.id), { method: 'PUT', body: { agent: body } });
              toast('智能体已更新', 'success');
            } else {
              await api('/api/agents', { method: 'POST', body: { agent: body } });
              toast('智能体已创建', 'success');
            }
            closeModal();
            await loadData();
            render();
          } catch (err) {
            btn.disabled = false;
            btn.textContent = editing ? '保存修改' : '创建智能体';
            toast(err.message || String(err), 'error');
          }
        };
      },
    });
  }

  async function deleteAgent(agent) {
    if (!agent || agent.builtin) return;
    const ok = await confirmDialog('删除智能体', `确定删除自定义智能体“${agent.name || agent.id}”吗？`, '删除');
    if (!ok) return;
    try {
      await api('/api/agents/' + encodeURIComponent(agent.id), { method: 'DELETE' });
      toast('智能体已删除', 'success');
      await loadData();
      render();
    } catch (err) { toast(err.message || String(err), 'error'); }
  }

  async function resetBuiltinAgent(agent) {
    if (!agent || !agent.builtin) return;
    const ok = await confirmDialog('恢复默认智能体', `确定移除“${agent.name || agent.id}”的本地定制并恢复内置默认配置吗？`, '恢复默认');
    if (!ok) return;
    try {
      await api('/api/agents/' + encodeURIComponent(agent.id), { method: 'DELETE' });
      toast('已恢复默认智能体', 'success');
      await loadData();
      render();
    } catch (err) { toast(err.message || String(err), 'error'); }
  }

  async function startChat(agent) {
    if (!App.hasPerm('chat')) { toast('当前账号无 AI 对话权限', 'error'); return; }
    const agentId = (agent && agent.id) || 'general';
    const title = `${(agent && agent.name) || agentId} 对话`;
    try {
      const data = await api('/api/sessions', { method: 'POST', body: { agent_id: agentId, title } });
      const session = data && data.session;
      if (!session || !session.id) throw new Error('创建会话失败');
      App.state.sessions = App.state.sessions || [];
      if (!App.state.sessions.some(s => s.id === session.id)) App.state.sessions.unshift(session);
      App.state.chat = App.state.chat || {};
      App.state.chat.sessionId = session.id;
      App.state.chat.session = session;
      App.state.chat.messages = [];
      App.state.chat.current = null;
      App.state.chat.busy = false;
      App.state.chat.streaming = false;
      App.state.chat.graphOpen = false;
      App.state.chat.pendingStart = { sessionId: session.id, prompt: '' };
      try { localStorage.setItem('zhijian.chat.session', session.id); } catch (e) { /* ignore */ }
      if (location.hash === '#/chat') App.route();
      else location.hash = '#/chat';
    } catch (err) {
      toast(err.message || String(err), 'error');
    }
  }

  App.pages.agents = async function (view) {
    view.innerHTML = `
      <div class="agents-page" id="agents-page">
        <div class="page-head">
          <div>
            <h2>智能体</h2>

          </div>
          <div class="page-actions">
            <button class="btn" id="agents-refresh" type="button">刷新</button>
            <button class="btn btn-primary" id="agents-add" type="button" data-perm="agents_manage">+ 新建智能体</button>
          </div>
        </div>
        <div class="agent-grid" id="agent-grid">
          <div class="card" style="grid-column:1/-1"><div class="empty"><span class="spinner"></span> 正在加载智能体…</div></div>
        </div>
      </div>`;
    const refresh = $('#agents-refresh', view);
    const add = $('#agents-add', view);
    if (refresh) refresh.onclick = async () => {
      try {
        await loadData();
        render();
        toast('智能体列表已刷新', 'success');
      } catch (err) { toast(err.message || String(err), 'error'); }
    };
    if (add) add.onclick = () => openAgentModal(null, 'create');
    try {
      await loadData();
      render();
    } catch (err) {
      const grid = document.getElementById('agent-grid');
      if (grid) {
        grid.innerHTML = `<div class="card" style="grid-column:1/-1"><div class="empty"><h3>加载智能体失败</h3><p>${esc(err.message || String(err))}</p><button class="btn" id="agents-retry" type="button">重试</button></div></div>`;
        const retry = document.getElementById('agents-retry');
        if (retry) retry.onclick = () => App.pages.agents(view);
      }
      toast(err.message || String(err), 'error');
    }
  };
})();
