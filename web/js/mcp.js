/* MCP servers page */
(function () {
  async function loadMCP() {
    const data = await api('/api/mcp');
    App.state.mcp = data.servers || [];
    renderMCP();
  }

  function parseArgs(text) {
    return String(text || '').split(/\r?\n/).map(x => x.trim()).filter(Boolean);
  }
  function parseEnv(text) {
    const env = {};
    for (const line of String(text || '').split(/\r?\n/)) {
      const t = line.trim();
      if (!t) continue;
      const i = t.indexOf('=');
      if (i <= 0) continue;
      env[t.slice(0, i).trim()] = t.slice(i + 1).trim();
    }
    return env;
  }
  function envToText(env) {
    if (!env) return '';
    return Object.entries(env).map(([k, v]) => `${k}=${v}`).join('\n');
  }
  function configToText(cfg) {
    const cmd = [cfg.command || ''].concat(cfg.args || []).join(' ');
    return cmd || '（未配置命令）';
  }

  function renderMCP() {
    const el = document.getElementById('mcp-grid');
    if (!el) return;
    const servers = App.state.mcp || [];
    if (!servers.length) {
      el.innerHTML = `<div class="card" style="grid-column:1/-1"><div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M9 7V3M15 7V3M7 7h10v5a5 5 0 0 1-10 0z"/><path d="M12 17v4"/></svg></div><h3>还没有 MCP 服务</h3><p>添加外部 MCP stdio 服务后，它提供的工具会以 <span class="code-inline">mcp__&lt;server&gt;__&lt;tool&gt;</span> 名称自动注册到智能体。可以使用项目内置的 <span class="code-inline">/app/mcp-demo</span> 体验。</p></div></div>`;
      return;
    }
    el.innerHTML = servers.map(cfg => {
      const status = cfg.running ? `<span class="badge badge-green"><span class="badge-dot"></span>运行中</span>`
        : cfg.error ? `<span class="badge badge-red">启动失败</span>`
        : cfg.enabled ? `<span class="badge badge-yellow">未启动</span>` : `<span class="badge badge-gray">已停用</span>`;
      const toolCount = (cfg.tools || []).length;
      const tools = toolCount ? `<details class="mcp-tools-fold"><summary>工具列表（${toolCount}）</summary><div class="mcp-tools">${cfg.tools.map(t => `<div class="mcp-tool"><strong>${esc(t.name)}</strong><div class="muted">${esc(t.description || '')}</div></div>`).join('')}</div></details>` : '';
      const error = cfg.error ? `<div class="mcp-error">${esc(cfg.error)}</div>` : '';
      const cmd = configToText(cfg);
      return `<div class="card mcp-card">
        <div class="mcp-top">
          <div><div class="mcp-name">${esc(cfg.name)} ${cfg.builtin ? '<span class="badge badge-blue">内置</span>' : ''}</div><div class="hint">${esc(cfg.description || 'stdio MCP 服务')}</div></div>
          ${status}
        </div>
        <div class="mcp-cmd" title="${esc(cmd)}">${esc(cmd)}</div>
        ${cfg.env && Object.keys(cfg.env).length ? `<div class="hint">环境变量：${esc(Object.keys(cfg.env).join(', '))}</div>` : ''}
        ${error}
        ${tools}
        <div class="provider-actions">
          <button class="btn btn-sm" data-act="test" data-id="${esc(cfg.id)}">测试连接</button>
          <button class="btn btn-sm" data-act="toggle" data-id="${esc(cfg.id)}">${cfg.enabled ? '停用' : '启用'}</button>
          ${cfg.builtin ? '' : `<button class="btn btn-sm" data-act="edit" data-id="${esc(cfg.id)}">编辑</button><span class="spacer"></span><button class="btn btn-sm danger-text" data-act="del" data-id="${esc(cfg.id)}">删除</button>`}
        </div>
      </div>`;
    }).join('');
    el.querySelectorAll('[data-act]').forEach(btn => {
      const id = btn.dataset.id;
      const cfg = (App.state.mcp || []).find(x => x.id === id);
      if (!cfg) return;
      btn.onclick = () => {
        if (btn.dataset.act === 'test') testMCP(cfg);
        else if (btn.dataset.act === 'edit') openMCPModal(cfg);
        else if (btn.dataset.act === 'del') deleteMCP(cfg);
        else if (btn.dataset.act === 'toggle') toggleMCP(cfg);
      };
    });
  }

  async function testMCP(cfg) {
    toast('正在测试 MCP 服务…', 'info', 1800);
    try {
      const data = await api('/api/mcp/test', { method: 'POST', body: cfg });
      if (!data.ok) {
        openModal({
          title: 'MCP 测试失败',
          html: `<div class="notice err">${esc(data.error || '未知错误')}</div>`,
          footer: `<button class="btn btn-primary" id="mt-close">关闭</button>`,
          onMount(root) { $('#mt-close', root).onclick = () => closeModal(); },
        });
        return;
      }
      const tools = data.tools || [];
      openModal({
        title: 'MCP 测试成功',
        wide: true,
        html: `<div class="notice" style="margin-bottom:10px">连接成功，共发现 ${tools.length} 个工具。</div>${tools.map(t => `<div class="mcp-tool" style="margin-bottom:6px"><strong>${esc(t.name)}</strong><div class="muted">${esc(t.description || '')}</div></div>`).join('') || '<div class="hint">该服务没有提供工具。</div>'}`,
        footer: `<button class="btn btn-primary" id="mt-close">关闭</button>`,
        onMount(root) { $('#mt-close', root).onclick = () => closeModal(); },
      });
    } catch (err) { toast(err.message, 'error'); }
  }

  async function toggleMCP(cfg) {
    try {
      const body = Object.assign({}, cfg, { enabled: !cfg.enabled });
      const data = await api('/api/mcp/' + encodeURIComponent(cfg.id), { method: 'PUT', body });
      App.state.mcp = data.servers || [];
      renderMCP();
      toast(body.enabled ? 'MCP 服务已启用' : 'MCP 服务已停用', 'success');
      App.refreshStatus();
    } catch (err) { toast(err.message, 'error'); }
  }

  async function deleteMCP(cfg) {
    const ok = await confirmDialog('删除 MCP 服务', `确定删除“${cfg.name}”吗？其提供的工具将不再可用。`, '删除');
    if (!ok) return;
    try {
      const data = await api('/api/mcp/' + encodeURIComponent(cfg.id), { method: 'DELETE' });
      App.state.mcp = data.servers || [];
      renderMCP();
      toast('MCP 服务已删除', 'success');
      App.refreshStatus();
    } catch (err) { toast(err.message, 'error'); }
  }

  function openMCPModal(existing) {
    const editing = !!existing;
    const cfg = existing || { name: '', description: '', command: '', args: [], env: {}, enabled: true };
    openModal({
      title: editing ? '编辑 MCP 服务' : '添加 MCP 服务',
      wide: true,
      html: `
        <div class="notice" style="margin-bottom:12px">当前仅支持 <strong>stdio</strong> 传输的 MCP 服务（本地子进程 JSON-RPC）。命令需在容器内可执行，例如内置演示服务 <span class="code-inline">/app/mcp-demo</span>。</div>
        <div class="form-grid">
          <div class="field"><label>服务名称 <span class="req">*</span></label><input id="mcp-name" type="text" value="${esc(cfg.name || '')}" placeholder="例如 demo" /></div>
          <div class="field"><label>说明</label><input id="mcp-desc" type="text" value="${esc(cfg.description || '')}" placeholder="可选" /></div>
          <div class="field full"><label>启动命令 <span class="req">*</span></label><input id="mcp-cmd" type="text" value="${esc(cfg.command || '')}" placeholder="/app/mcp-demo 或 npx -y @modelcontextprotocol/server-filesystem" /></div>
          <div class="field"><label>参数（每行一个）</label><textarea id="mcp-args" rows="3" placeholder="/data">${esc((cfg.args || []).join('\n'))}</textarea></div>
          <div class="field"><label>环境变量（每行 KEY=VALUE）</label><textarea id="mcp-env" rows="3" placeholder="API_KEY=xxx">${esc(envToText(cfg.env || {}))}</textarea></div>
          <div class="field full"><label class="checkbox"><input id="mcp-enabled" type="checkbox" ${cfg.enabled ? 'checked' : ''}/> 保存后立即启动并注册工具</label></div>
        </div>
        <div id="mcp-test-result" style="margin-top:6px"></div>`,
      footer: `<button class="btn" id="mcp-test">测试连接</button><span class="spacer"></span><button class="btn" id="mcp-cancel">取消</button><button class="btn btn-primary" id="mcp-save">${editing ? '保存修改' : '保存并启动'}</button>`,
      onMount(root) {
        const collect = () => ({
          id: editing ? existing.id : undefined,
          name: $('#mcp-name', root).value.trim(),
          description: $('#mcp-desc', root).value.trim(),
          command: $('#mcp-cmd', root).value.trim(),
          args: parseArgs($('#mcp-args', root).value),
          env: parseEnv($('#mcp-env', root).value),
          enabled: $('#mcp-enabled', root).checked,
        });
        const resultEl = $('#mcp-test-result', root);
        $('#mcp-cancel', root).onclick = () => closeModal();
        $('#mcp-test', root).onclick = async () => {
          const body = collect();
          if (!body.command) { toast('请填写启动命令', 'error'); return; }
          const btn = $('#mcp-test', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>测试中';
          resultEl.innerHTML = `<div class="notice">正在启动并获取工具列表…</div>`;
          try {
            const data = await api('/api/mcp/test', { method: 'POST', body });
            if (!data.ok) {
              resultEl.innerHTML = `<div class="notice err">${esc(data.error || '连接失败')}</div>`;
            } else {
              const tools = data.tools || [];
              resultEl.innerHTML = `<div class="notice">连接成功，发现 ${tools.length} 个工具：${tools.map(t => `<div class="mcp-tool" style="margin-top:5px"><strong>${esc(t.name)}</strong> <span class="muted">${esc(t.description || '')}</span></div>`).join('')}</div>`;
            }
          } catch (err) {
            resultEl.innerHTML = `<div class="notice err">${esc(err.message)}</div>`;
          } finally { btn.disabled = false; btn.textContent = '测试连接'; }
        };
        $('#mcp-save', root).onclick = async () => {
          const body = collect();
          if (!body.name || !body.command) { toast('服务名称和启动命令不能为空', 'error'); return; }
          const btn = $('#mcp-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存并启动中';
          try {
            const data = await api(editing ? '/api/mcp/' + encodeURIComponent(existing.id) : '/api/mcp', { method: editing ? 'PUT' : 'POST', body });
            App.state.mcp = data.servers || [];
            closeModal();
            renderMCP();
            toast('MCP 服务已保存并重新加载', 'success');
            App.refreshStatus();
          } catch (err) {
            btn.disabled = false; btn.textContent = editing ? '保存修改' : '保存并启动';
            toast(err.message, 'error');
          }
        };
      },
    });
  }

  App.pages.mcp = async function (view) {
    view.innerHTML = `
      <div class="page-head">
        <div><h2>MCP 服务</h2><p class="page-desc">内置与外部 stdio MCP 工具</p></div>
        <div class="page-actions">
          <button class="btn" id="mcp-reload">重新加载</button>
          <button class="btn btn-primary" id="mcp-add">+ 添加 MCP 服务</button>
        </div>
      </div>
      <div class="notice" style="margin-bottom:14px">MCP 服务以子进程运行，工具自动注册为 <span class="code-inline">mcp__&lt;server&gt;__&lt;tool&gt;</span>；内置 <span class="code-inline">database</span> / <span class="code-inline">host</span> / <span class="code-inline">system</span> 服务开箱即用。</div>
      <div class="card-grid" id="mcp-grid"></div>`;
    $('#mcp-add', view).onclick = () => openMCPModal(null);
    $('#mcp-reload', view).onclick = async () => {
      const btn = $('#mcp-reload', view);
      btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>加载中';
      try {
        const data = await api('/api/mcp/reload', { method: 'POST' });
        App.state.mcp = data.servers || [];
        renderMCP();
        toast('MCP 服务已重新加载', 'success');
        App.refreshStatus();
      } catch (err) { toast(err.message, 'error'); }
      finally { btn.disabled = false; btn.textContent = '重新加载'; }
    };
    await loadMCP();
  };
})();
