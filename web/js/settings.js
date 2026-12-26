/* System settings: model providers, local sensitive gateway, audit stats */
(function () {
  const CONTEXT_PRESETS = [
    { key: 'deepseek', label: 'DeepSeek V3.2 / R1', context_window: 128000, max_tokens: 8192, temperature: 0.6, keep_recent: 10, thinking_type: '', reasoning_effort: '', max_tokens_field: '' },
    { key: 'qwen3', label: 'Qwen3 系列', context_window: 131072, max_tokens: 32768, temperature: 0.6, keep_recent: 12, thinking_type: '', reasoning_effort: '', max_tokens_field: '' },
    { key: 'gpt-4.1', label: 'GPT-4.1', context_window: 1047576, max_tokens: 32768, temperature: 0.2, keep_recent: 12, thinking_type: '', reasoning_effort: '', max_tokens_field: '' },
    { key: 'gpt-4o', label: 'GPT-4o', context_window: 128000, max_tokens: 16384, temperature: 0.2, keep_recent: 10, thinking_type: '', reasoning_effort: '', max_tokens_field: '' },
    { key: 'claude-sonnet-4.5', label: 'Claude Sonnet 4.5', context_window: 200000, max_tokens: 16000, temperature: 0.3, keep_recent: 12, thinking_type: 'adaptive', reasoning_effort: 'medium', max_tokens_field: '' },
    { key: 'gemini-2.5-pro', label: 'Gemini 2.5 Pro', context_window: 1048576, max_tokens: 65536, temperature: 0.2, keep_recent: 12, thinking_type: '', reasoning_effort: '', max_tokens_field: '' },
    { key: 'kimi-k2', label: 'Kimi K2', context_window: 131072, max_tokens: 8192, temperature: 0.6, keep_recent: 10, thinking_type: '', reasoning_effort: '', max_tokens_field: '' },
    { key: 'glm-4.6', label: 'GLM-4.6', context_window: 200000, max_tokens: 8192, temperature: 0.6, keep_recent: 10, thinking_type: '', reasoning_effort: '', max_tokens_field: '' },
    { key: 'ollama-32k', label: 'Ollama 本地 32K', context_window: 32768, max_tokens: 4096, temperature: 0.3, keep_recent: 8, thinking_type: '', reasoning_effort: '', max_tokens_field: '' },
    { key: 'custom', label: '自定义', custom: true },
  ];

  const PRESETS = [
    { key: 'openai', label: 'OpenAI', name: 'OpenAI', protocol: 'openai', base: 'https://api.openai.com/v1', model: 'gpt-4o', context: 'gpt-4o' },
    { key: 'deepseek', label: 'DeepSeek', name: 'DeepSeek', protocol: 'openai', base: 'https://api.deepseek.com/v1', model: 'deepseek-chat', context: 'deepseek' },
    { key: 'qwen', label: '通义千问', name: '通义千问 Qwen', protocol: 'openai', base: 'https://dashscope.aliyuncs.com/compatible-mode/v1', model: 'qwen-plus', context: 'qwen3' },
    { key: 'moonshot', label: 'Kimi', name: 'Kimi / Moonshot', protocol: 'openai', base: 'https://api.moonshot.cn/v1', model: 'kimi-k2-turbo-preview', context: 'kimi-k2' },
    { key: 'zhipu', label: '智谱 GLM', name: '智谱 GLM', protocol: 'openai', base: 'https://open.bigmodel.cn/api/paas/v4', model: 'glm-4.6', context: 'glm-4.6' },
    { key: 'ollama', label: 'Ollama', name: 'Ollama 本地', protocol: 'openai', base: 'http://host.docker.internal:11434/v1', model: 'qwen2.5:14b', context: 'ollama-32k' },
    { key: 'anthropic', label: 'Anthropic', name: 'Anthropic', protocol: 'anthropic', base: 'https://api.anthropic.com', model: 'claude-sonnet-4-5', context: 'claude-sonnet-4.5' },
    { key: 'gemini', label: 'Gemini', name: 'Gemini (OpenAI 兼容)', protocol: 'openai', base: 'https://generativelanguage.googleapis.com/v1beta/openai', model: 'gemini-2.5-pro', context: 'gemini-2.5-pro' },
    { key: 'responses', label: 'OpenAI Responses', name: 'OpenAI Responses', protocol: 'openai-responses', base: 'https://api.openai.com/v1', model: 'gpt-5', context: 'custom', context_window: 128000, max_tokens: 8192, temperature: 0.2, keep_recent: 10 },
  ];

  const RULE_LABELS = {
    private_key: '私钥 PEM 块',
    credentials: '密码 / 密钥 / Token 键值',
    url_credentials: 'URL 内嵌账号密码',
    bearer_jwt: 'Bearer / Basic 与 JWT',
    id_card: '身份证号',
    mobile: '手机号',
    bank_card: '银行卡号',
    ip_address: 'IP 地址转换',
    asset_alias: '资产地址转换',
  };

  const TAB_TITLES = { model: '模型配置', sensitive: '脱敏网关', audit: '审计统计' };

  let rulesCatalog = [];
  let sensitiveGlobal = null;
  let sensitiveProjects = [];
  let sensitiveLoaded = false;
  let sensitiveError = '';
  let auditStats = null;
  let auditIntegrity = null;
  let auditProjects = [];
  let auditProjectId = '';

  function normalizeConfig(cfg) {
    const next = cfg && typeof cfg === 'object' ? cfg : { providers: [], active_provider_id: '' };
    if (typeof next.sensitive_sanitize !== 'boolean') next.sensitive_sanitize = true;
    if (!Array.isArray(next.providers)) next.providers = [];
    if (!Array.isArray(next.sensitive_rule_ids)) next.sensitive_rule_ids = null;
    return next;
  }

  function findContextPreset(key) {
    if (!key) return null;
    return CONTEXT_PRESETS.find(x => x.key === key || x.label === key) || null;
  }

  function contextPresetLabel(key) {
    const cp = findContextPreset(key);
    return cp ? cp.label : (key || '');
  }

  async function loadConfig() {
    const cfg = normalizeConfig(await api('/api/config'));
    App.state.config = cfg;
    renderProviders();
    renderPromptExtra();
    renderSensitive();
  }

  function renderProviders() {
    const el = document.getElementById('providers-grid');
    if (!el) return;
    const cfg = App.state.config || { providers: [], active_provider_id: '' };
    const providers = cfg.providers || [];
    if (!providers.length) {
      el.innerHTML = `<div class="card" style="grid-column:1/-1"><div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/></svg></div><h3>还没有模型配置</h3><p>添加一个 OpenAI 兼容、OpenAI Responses 或 Anthropic Messages 协议的模型服务，即可开始解析标准、生成测评记录和使用智能对话。</p><button class="btn btn-primary" id="prov-empty-add">添加模型</button></div></div>`;
      const b = document.getElementById('prov-empty-add');
      if (b) b.onclick = () => openProviderModal(null);
      return;
    }
    el.innerHTML = providers.map(p => {
      const active = p.id === cfg.active_provider_id;
      const keyState = p.api_key ? '<span class="badge badge-green">Key 已配置</span>' : '<span class="badge badge-gray">无 Key / 本地</span>';
      return `<div class="card provider-card ${active ? 'active' : ''}">
        <div class="provider-top">
          <div>
            <div class="provider-name">${esc(p.name || p.model)} ${active ? '<span class="badge badge-blue">当前使用</span>' : ''}</div>
            <div class="hint">${esc(protocolLabel(p.protocol))}</div>
          </div>
          ${keyState}
        </div>
        <div class="provider-url">${esc(p.base_url || '（使用默认地址）')}</div>
        <div class="provider-meta">
          <span>模型：<strong>${esc(p.model)}</strong></span>
          <span>温度：${p.temperature == null ? '默认' : p.temperature}</span>
          <span>最大输出：${p.max_tokens || '默认'}</span>
          <span>上下文窗口：${p.context_window || '默认'}</span>
          <span>保留最近：${p.keep_recent || '默认'}${p.keep_recent ? ' 条' : ''}</span>
          ${p.context_preset ? `<span>规格：${esc(contextPresetLabel(p.context_preset))}</span>` : ''}
          ${p.thinking_type ? `<span>思考：${esc(p.thinking_type)}</span>` : ''}
          ${p.reasoning_effort ? `<span>推理强度：${esc(p.reasoning_effort)}</span>` : ''}
        </div>
        <div class="provider-actions">
          ${active ? '' : `<button class="btn btn-primary btn-sm" data-act="active" data-id="${esc(p.id)}">设为当前</button>`}
          <button class="btn btn-sm" data-act="test" data-id="${esc(p.id)}">测试连接</button>
          <button class="btn btn-sm" data-act="edit" data-id="${esc(p.id)}">编辑</button>
          <span class="spacer"></span>
          <button class="btn btn-sm danger-text" data-act="del" data-id="${esc(p.id)}">删除</button>
        </div>
      </div>`;
    }).join('');
    el.querySelectorAll('[data-act]').forEach(btn => {
      const p = providers.find(x => x.id === btn.dataset.id);
      if (!p) return;
      btn.onclick = () => {
        if (btn.dataset.act === 'active') setActive(p);
        else if (btn.dataset.act === 'test') testProvider(p);
        else if (btn.dataset.act === 'edit') openProviderModal(p);
        else if (btn.dataset.act === 'del') deleteProvider(p);
      };
    });
  }

  function renderPromptExtra() {
    const el = document.getElementById('sp-extra');
    if (el) el.value = (App.state.config && App.state.config.system_prompt_extra) || '';
  }

  function renderSensitive() {
    const cb = document.getElementById('cfg-sensitive-sanitize');
    if (!cb) return;
    const on = App.state.config ? App.state.config.sensitive_sanitize !== false : true;
    cb.checked = on;
    const badge = document.getElementById('cfg-sensitive-badge');
    if (badge) {
      badge.className = `badge ${on ? 'badge-green' : 'badge-red'}`;
      badge.textContent = on ? '已开启' : '已关闭';
    }
  }

  async function setActive(p) {
    try {
      const cfg = await api('/api/config/active', { method: 'POST', body: { provider_id: p.id } });
      App.state.config = normalizeConfig(cfg);
      renderProviders();
      toast(`已切换当前模型：${p.name || p.model}`, 'success');
      App.refreshStatus();
    } catch (err) { toast(err.message, 'error'); }
  }

  async function testProvider(p) {
    const btn = document.querySelector(`[data-act="test"][data-id="${CSS.escape(p.id)}"]`);
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>测试中'; }
    try {
      const data = await api('/api/config/test', { method: 'POST', body: p });
      if (!data.ok) {
        openModal({
          title: '连接测试失败',
          html: `<div class="notice err">${esc(data.error || '未知错误')}</div><div class="hint" style="margin-top:8px">耗时 ${data.latency_ms || 0} ms。请检查 Base URL、模型名称、API Key 和网络。</div>`,
          footer: `<button class="btn btn-primary" id="pt-close">关闭</button>`,
          onMount(root) { $('#pt-close', root).onclick = () => closeModal(); },
        });
      } else {
        openModal({
          title: '连接测试成功',
          html: `<div class="notice">模型返回：<strong>${esc(data.reply || '')}</strong></div><div class="hint" style="margin-top:8px">耗时 ${data.latency_ms || 0} ms。</div>`,
          footer: `<button class="btn btn-primary" id="pt-close">关闭</button>`,
          onMount(root) { $('#pt-close', root).onclick = () => closeModal(); },
        });
      }
    } catch (err) { toast(err.message, 'error'); }
    finally { if (btn) { btn.disabled = false; btn.textContent = '测试连接'; } }
  }

  async function deleteProvider(p) {
    const ok = await confirmDialog('删除模型配置', `确定删除“${p.name || p.model}”吗？使用该配置的会话将在下一轮使用新的默认模型。`, '删除');
    if (!ok) return;
    try {
      const cfg = JSON.parse(JSON.stringify(App.state.config || {}));
      cfg.providers = (cfg.providers || []).filter(x => x.id !== p.id);
      if (cfg.active_provider_id === p.id) cfg.active_provider_id = '';
      const next = normalizeConfig(await api('/api/config', { method: 'PUT', body: cfg }));
      App.state.config = next;
      renderProviders();
      toast('模型配置已删除', 'success');
      App.refreshStatus();
    } catch (err) { toast(err.message, 'error'); }
  }

  function openProviderModal(existing) {
    const editing = !!existing;
    const p = existing || {
      name: '', protocol: 'openai', base_url: '', model: '', api_key: '',
      temperature: 0.6, max_tokens: 8192, context_window: 128000, keep_recent: 10,
      context_preset: 'custom', thinking_type: '', reasoning_effort: '', max_tokens_field: '',
    };
    const currentContext = findContextPreset(p.context_preset);
    const currentContextKey = currentContext ? currentContext.key : 'custom';
    const presetHtml = PRESETS.map((x, i) => `<button type="button" class="preset-btn" data-preset="${i}">${esc(x.label)}</button>`).join('');
    const contextOptions = CONTEXT_PRESETS.map(x => {
      const suffix = x.custom ? '' : `（${fmtNum(x.context_window)} 上下文 / ${fmtNum(x.max_tokens)} 输出 / 温度 ${x.temperature} / 保留 ${x.keep_recent} 条）`;
      return `<option value="${esc(x.key)}" ${currentContextKey === x.key ? 'selected' : ''}>${esc(x.label + suffix)}</option>`;
    }).join('');
    const protocolOptions = [
      ['openai', 'OpenAI Chat Completions（兼容 DeepSeek / Qwen / Ollama 等）'],
      ['openai-responses', 'OpenAI Responses API（/responses）'],
      ['anthropic', 'Anthropic Messages API（Claude 及兼容网关）'],
    ].map(([v, l]) => `<option value="${v}" ${p.protocol === v ? 'selected' : ''}>${l}</option>`).join('');
    const thinkingOptions = [
      ['', '默认'],
      ['enabled', '启用（enabled）'],
      ['disabled', '禁用（disabled）'],
      ['adaptive', '自适应（adaptive）'],
    ].map(([v, l]) => `<option value="${v}" ${(p.thinking_type || '') === v ? 'selected' : ''}>${l}</option>`).join('');
    const effortValues = [
      ['', '默认'],
      ['low', '低（low）'],
      ['medium', '中（medium）'],
      ['high', '高（high）'],
    ];
    if (p.reasoning_effort && !effortValues.some(([v]) => v === p.reasoning_effort)) {
      effortValues.push([p.reasoning_effort, `${p.reasoning_effort}（已有配置）`]);
    }
    const effortOptions = effortValues.map(([v, l]) => `<option value="${esc(v)}" ${(p.reasoning_effort || '') === v ? 'selected' : ''}>${esc(l)}</option>`).join('');
    openModal({
      title: editing ? '编辑模型配置' : '添加模型配置',
      xl: true,
      html: `
        <div class="field"><label>快速预设</label><div class="preset-row">${presetHtml}</div><div class="hint">预设会填充协议、地址、模型名称及推荐的上下文规格，点击后仍可修改模型名称、API Key 与各项参数。</div></div>
        <div class="form-grid">
          <div class="field"><label>模型显示名称</label><input id="pf-name" type="text" value="${esc(p.name || '')}" placeholder="例如：DeepSeek 生产 / 公司专用模型" /><div class="hint">用于页面顶部、模型列表与对话显示，可任意自定义；留空则使用模型名称。</div></div>
          <div class="field"><label>协议</label><select id="pf-protocol">${protocolOptions}</select></div>
          <div class="field full"><label>Base URL</label><input id="pf-base" type="text" value="${esc(p.base_url || '')}" placeholder="https://api.deepseek.com/v1" /><div class="hint">OpenAI 兼容：BaseURL + <span class="code-inline">/chat/completions</span>；Responses：BaseURL + <span class="code-inline">/responses</span>；Anthropic：BaseURL + <span class="code-inline">/v1/messages</span>。根地址会自动补全 /v1。</div></div>
          <div class="field"><label>模型名称 <span class="req">*</span></label><input id="pf-model" type="text" value="${esc(p.model || '')}" placeholder="deepseek-chat / qwen-plus / claude-sonnet-4-5" /></div>
          <div class="field"><label>API Key</label><input id="pf-key" type="password" value="" placeholder="${editing && p.api_key ? '已保存，留空保持不变' : '本地 Ollama 可留空'}" autocomplete="new-password" /></div>
          <div class="field full"><label>上下文规格预设</label><select id="pf-context-preset">${contextOptions}</select><div class="hint">选择主流模型推荐规格后自动填充上下文窗口、最大输出、温度、保留消息数与思考参数；所有字段仍可手动修改（可自定义）。DeepSeek R1 建议将思考模式设为“启用”、推理强度设为“中”。</div></div>
          <div class="field"><label>上下文窗口 Tokens</label><input id="pf-context" type="number" min="4096" step="1024" max="2000000" value="${p.context_window || 128000}" /></div>
          <div class="field"><label>最大输出 Tokens</label><input id="pf-maxtokens" type="number" min="256" step="256" value="${p.max_tokens || 8192}" /></div>
          <div class="field"><label>保留最近消息数</label><input id="pf-keep" type="number" min="2" max="50" step="1" value="${p.keep_recent || 10}" /></div>
          <div class="field"><label>温度 Temperature</label><input id="pf-temp" type="number" step="0.1" min="0" max="2" value="${p.temperature == null ? 0.6 : p.temperature}" /></div>
          <div class="field"><label>思考模式</label><select id="pf-thinking">${thinkingOptions}</select></div>
          <div class="field"><label>推理强度</label><select id="pf-effort">${effortOptions}</select></div>
          <div class="field"><label>OpenAI max_tokens 字段</label><select id="pf-maxfield"><option value="" ${!p.max_tokens_field ? 'selected' : ''}>max_tokens（默认）</option><option value="max_completion_tokens" ${p.max_tokens_field === 'max_completion_tokens' ? 'selected' : ''}>max_completion_tokens（OpenAI 推理模型）</option></select></div>
          <div class="field full" id="pf-range-warn" style="display:none"><div class="notice warn"></div></div>
          <div class="field full">
            <div class="template-help">
              <p><strong>上下文窗口</strong>：模型单次可接收的上下文上限（包含系统提示、历史消息与工具结果等），越大可放入的材料越多，但请求成本和延迟也可能上升。</p>
              <p><strong>最大输出 Tokens</strong>：单次回复允许生成的最大 Tokens；设置过小可能截断长测评记录或报告。</p>
              <p><strong>保留最近消息数 keep_recent</strong>：多轮对话中始终保留的最近消息条数（2–50），其余历史按上下文预算裁剪。</p>
              <p><strong>注意</strong>：最大输出 Tokens 应小于或等于上下文窗口 Tokens；不同服务商对上下限有差异，请以实际模型文档为准。</p>
            </div>
          </div>
        </div>
        <div id="pf-test-result" style="margin-top:4px"></div>`,
      footer: `<button class="btn" id="pf-test">测试连接</button><span class="spacer"></span><button class="btn" id="pf-cancel">取消</button><button class="btn btn-primary" id="pf-save">${editing ? '保存修改' : '添加模型'}</button>`,
      onMount(root) {
        const collect = () => {
          const tempRaw = $('#pf-temp', root).value.trim();
          const keepRaw = $('#pf-keep', root).value.trim();
          return {
            id: editing ? existing.id : '',
            name: $('#pf-name', root).value.trim() || $('#pf-model', root).value.trim(),
            protocol: $('#pf-protocol', root).value,
            base_url: $('#pf-base', root).value.trim(),
            model: $('#pf-model', root).value.trim(),
            api_key: $('#pf-key', root).value.trim(),
            temperature: tempRaw === '' ? null : Number(tempRaw),
            max_tokens: Number($('#pf-maxtokens', root).value || 0),
            context_window: Number($('#pf-context', root).value || 0),
            keep_recent: keepRaw === '' ? 10 : Number(keepRaw),
            thinking_type: $('#pf-thinking', root).value,
            reasoning_effort: $('#pf-effort', root).value,
            max_tokens_field: $('#pf-maxfield', root).value,
            context_preset: $('#pf-context-preset', root).value || 'custom',
          };
        };
        const validate = body => {
          if (!body.model) return '模型名称不能为空';
          if (!Number.isInteger(body.context_window) || body.context_window <= 0) return '上下文窗口 Tokens 必须为大于 0 的整数';
          if (!Number.isInteger(body.max_tokens) || body.max_tokens <= 0) return '最大输出 Tokens 必须为大于 0 的整数';
          if (!Number.isInteger(body.keep_recent) || body.keep_recent < 2 || body.keep_recent > 50) return '保留最近消息数需为 2–50 之间的整数';
          if (body.temperature !== null && (!Number.isFinite(body.temperature) || body.temperature < 0 || body.temperature > 2)) return '温度需在 0–2 之间';
          if (body.max_tokens > body.context_window) return '最大输出 Tokens 不能大于上下文窗口 Tokens';
          return '';
        };
        const updateRangeWarn = () => {
          const box = $('#pf-range-warn', root);
          const notice = box ? box.querySelector('.notice') : null;
          if (!box || !notice) return;
          const ctx = Number($('#pf-context', root).value || 0);
          const max = Number($('#pf-maxtokens', root).value || 0);
          if (ctx > 0 && max > ctx) {
            box.style.display = '';
            notice.textContent = `最大输出 Tokens（${fmtNum(max)}）大于上下文窗口（${fmtNum(ctx)}），可能导致请求失败，请调低最大输出或增大上下文窗口。`;
          } else {
            box.style.display = 'none';
          }
        };
        const applyContextPreset = (key, fallback) => {
          const sel = $('#pf-context-preset', root);
          let cp = findContextPreset(key);
          if (!cp) cp = findContextPreset('custom');
          if (sel && cp) sel.value = cp.key;
          if (cp && cp.custom) {
            if (fallback) {
              if (fallback.context_window != null) $('#pf-context', root).value = fallback.context_window;
              if (fallback.max_tokens != null) $('#pf-maxtokens', root).value = fallback.max_tokens;
              if (fallback.temperature != null) $('#pf-temp', root).value = fallback.temperature;
              if (fallback.keep_recent != null) $('#pf-keep', root).value = fallback.keep_recent;
              $('#pf-thinking', root).value = fallback.thinking_type || '';
              $('#pf-effort', root).value = fallback.reasoning_effort || '';
              $('#pf-maxfield', root).value = fallback.max_tokens_field || '';
            }
            updateRangeWarn();
            return;
          }
          $('#pf-context', root).value = cp.context_window;
          $('#pf-maxtokens', root).value = cp.max_tokens;
          $('#pf-temp', root).value = cp.temperature;
          $('#pf-keep', root).value = cp.keep_recent;
          $('#pf-thinking', root).value = cp.thinking_type || '';
          $('#pf-effort', root).value = cp.reasoning_effort || '';
          $('#pf-maxfield', root).value = cp.max_tokens_field || '';
          updateRangeWarn();
        };
        $('#pf-context', root).addEventListener('input', updateRangeWarn);
        $('#pf-maxtokens', root).addEventListener('input', updateRangeWarn);
        $('#pf-context-preset', root).onchange = () => {
          const key = $('#pf-context-preset', root).value;
          const cp = findContextPreset(key);
          if (cp && cp.custom) { updateRangeWarn(); return; }
          applyContextPreset(key);
        };
        root.querySelectorAll('[data-preset]').forEach(btn => {
          btn.onclick = () => {
            const x = PRESETS[Number(btn.dataset.preset)];
            if (!x) return;
            $('#pf-name', root).value = x.name;
            $('#pf-protocol', root).value = x.protocol;
            $('#pf-base', root).value = x.base;
            $('#pf-model', root).value = x.model;
            applyContextPreset(x.context, x);
            toast(`已填入 ${x.label} 预设（含上下文规格），请补充 API Key`, 'info', 2400);
          };
        });
        updateRangeWarn();
        $('#pf-cancel', root).onclick = () => closeModal();
        $('#pf-test', root).onclick = async () => {
          const body = collect();
          if (!body.model) { toast('模型名称不能为空', 'error'); return; }
          const btn = $('#pf-test', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>测试中';
          const resEl = $('#pf-test-result', root);
          resEl.innerHTML = `<div class="notice">正在请求模型服务…</div>`;
          try {
            const data = await api('/api/config/test', { method: 'POST', body });
            resEl.innerHTML = data.ok
              ? `<div class="notice">连接成功 · 返回 <strong>${esc(data.reply || '')}</strong> · ${data.latency_ms || 0} ms</div>`
              : `<div class="notice err">连接失败：${esc(data.error || '未知错误')} · ${data.latency_ms || 0} ms</div>`;
          } catch (err) {
            resEl.innerHTML = `<div class="notice err">${esc(err.message)}</div>`;
          } finally { btn.disabled = false; btn.textContent = '测试连接'; }
        };
        $('#pf-save', root).onclick = async () => {
          const body = collect();
          const err = validate(body);
          if (err) { toast(err, 'error'); return; }
          const btn = $('#pf-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            const cfg = JSON.parse(JSON.stringify(App.state.config || { providers: [], active_provider_id: '' }));
            cfg.providers = cfg.providers || [];
            if (editing) {
              const idx = cfg.providers.findIndex(x => x.id === existing.id);
              if (idx >= 0) cfg.providers[idx] = body; else cfg.providers.push(body);
            } else {
              cfg.providers.push(body);
            }
            const next = normalizeConfig(await api('/api/config', { method: 'PUT', body: cfg }));
            App.state.config = next;
            closeModal();
            renderProviders();
            renderSensitive();
            toast(editing ? '模型配置已更新' : '模型配置已添加', 'success');
            App.refreshStatus();
          } catch (e) {
            btn.disabled = false; btn.textContent = editing ? '保存修改' : '添加模型';
            toast(e.message, 'error');
          }
        };
      },
    });
  }

  /* ---------------- Sensitive gateway helpers ---------------- */

  function normalizeRule(r) {
    return {
      id: String(r.id != null ? r.id : (r.ID != null ? r.ID : '')),
      name: r.name || r.Name || r.id || r.ID || '',
      desc: r.description || r.Description || '',
      example: r.example || r.Example || '',
      pattern: r.pattern || r.Pattern || '',
      replacement: r.replacement || r.Replacement || '',
      builtin: !!(r.builtin != null ? r.builtin : r.Builtin),
      overridden: !!(r.overridden != null ? r.overridden : r.Overridden),
    };
  }

  function ruleLabel(id) {
    if (RULE_LABELS[id]) return RULE_LABELS[id];
    const r = rulesCatalog.find(x => x.id === id);
    return r ? r.name : id;
  }

  function fmtTime(s) {
    if (!s) return '—';
    const d = new Date(s);
    if (isNaN(d.getTime())) return String(s);
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  function isErrorStatus(status) {
    return /err|fail|denied|timeout|失败|异常/i.test(String(status || ''));
  }

  function ruleSummary(rules) {
    if (!rules || typeof rules !== 'object') return '';
    return Object.entries(rules)
      .filter(([, v]) => Number(v) > 0)
      .sort((a, b) => Number(b[1]) - Number(a[1]))
      .map(([k, v]) => `${ruleLabel(k)} ${fmtNum(v)}`)
      .join('、');
  }

  function auditEventEntries(e) {
    const rules = e && e.rules && typeof e.rules === 'object' ? e.rules : {};
    const samples = e && e.samples && typeof e.samples === 'object' ? e.samples : {};
    const entries = [];
    const seen = {};
    Object.entries(rules)
      .filter(([, v]) => Number(v) > 0)
      .sort((a, b) => Number(b[1]) - Number(a[1]))
      .forEach(([id, count]) => {
        seen[id] = true;
        entries.push({ id, count: Number(count), samples: Array.isArray(samples[id]) ? samples[id] : [] });
      });
    Object.entries(samples).forEach(([id, list]) => {
      if (seen[id] || !Array.isArray(list) || !list.length) return;
      entries.push({ id, count: 0, samples: list });
    });
    return entries;
  }

  function auditEventDetail(e) {
    const entries = auditEventEntries(e);
    if (!entries.length) return '<span class="muted">—</span>';
    const line = 'font-family:var(--font-mono,monospace);font-size:11px;color:#475569;line-height:1.55;word-break:break-word';
    return `<div style="display:flex;flex-direction:column;gap:5px">` + entries.map(en => {
      const count = en.count ? ` <span class="muted">×${fmtNum(en.count)}</span>` : '';
      const samples = en.samples.length
        ? en.samples.map(s => `<div style="${line}">${esc(s)}</div>`).join('')
        : `<div class="muted" style="font-size:11px">—</div>`;
      return `<div style="display:flex;gap:12px;align-items:flex-start">
        <div style="min-width:148px;font-size:11.5px;color:#334155">${esc(ruleLabel(en.id))}${count}</div>
        <div style="min-width:0;flex:1">${samples}</div>
      </div>`;
    }).join('') + `</div>`;
  }

  function openSensitiveRuleModal(rule) {
    const editing = !!rule;
    const builtin = !!(rule && rule.builtin);
    const r = rule || { name: '', desc: '', example: '', pattern: '', replacement: '' };
    openModal({
      title: editing ? `编辑脱敏规则 · ${r.name}` : '新增脱敏规则',
      wide: true,
      html: `
        <div class="notice" style="margin-bottom:12px">${builtin
          ? '内置规则由系统匹配算法实现，可修改名称、说明和示例；如需自定义正则匹配，请新增规则。'
          : '自定义规则使用 Go 正则表达式匹配，替换文本为字面量（留空默认替换为 [已脱敏]）。修改后立即生效。'}</div>
        <div class="form-grid">
          <div class="field full"><label>规则名称 <span class="req">*</span></label><input id="sr-name" type="text" maxlength="80" value="${esc(r.name || '')}" placeholder="例如：内部工号 / 项目编号" /></div>
          <div class="field full"><label>规则说明</label><input id="sr-desc" type="text" maxlength="300" value="${esc(r.desc || '')}" placeholder="说明匹配对象与脱敏方式" /></div>
          <div class="field full"><label>示例</label><input id="sr-example" type="text" maxlength="500" value="${esc(r.example || '')}" placeholder="例如：EMP-20260001 → [已脱敏]" /></div>
          ${builtin ? '' : `
          <div class="field full"><label>匹配正则 <span class="req">*</span></label><input id="sr-pattern" type="text" class="mono" value="${esc(r.pattern || '')}" placeholder="例如：\bEMP-\d{6,}\b" /><div class="hint">使用 Go RE2 正则语法；匹配到的文本将替换为下方替换文本。</div></div>
          <div class="field full"><label>替换文本</label><input id="sr-replacement" type="text" class="mono" value="${esc(r.replacement || '')}" placeholder="留空默认 [已脱敏]" /></div>`}
        </div>`,
      footer: `<button class="btn" id="sr-cancel">取消</button><button class="btn btn-primary" id="sr-save">${editing ? '保存修改' : '新增规则'}</button>`,
      onMount(root) {
        $('#sr-cancel', root).onclick = () => closeModal();
        $('#sr-save', root).onclick = async () => {
          const body = {
            name: $('#sr-name', root).value.trim(),
            description: $('#sr-desc', root).value.trim(),
            example: $('#sr-example', root).value.trim(),
          };
          if (!builtin) {
            body.pattern = $('#sr-pattern', root).value.trim();
            body.replacement = $('#sr-replacement', root).value.trim();
            if (!body.pattern) { toast('匹配正则不能为空', 'error'); return; }
          }
          if (!body.name) { toast('规则名称不能为空', 'error'); return; }
          const btn = $('#sr-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            const res = await api(editing ? '/api/sensitive/rules/' + encodeURIComponent(rule.id) : '/api/sensitive/rules', {
              method: editing ? 'PUT' : 'POST', body,
            });
            if (res && Array.isArray(res.rules)) {
              rulesCatalog = res.rules.map(normalizeRule).filter(item => item.id);
            }
            closeModal();
            toast(editing ? '脱敏规则已更新' : '脱敏规则已新增', 'success');
            await loadSensitive();
            if (auditStats) await loadAudit(false);
          } catch (err) {
            btn.disabled = false; btn.textContent = editing ? '保存修改' : '新增规则';
            toast(err.message || String(err), 'error');
          }
        };
      },
    });
  }

  async function deleteSensitiveRule(rule) {
    if (!rule) return;
    const builtin = !!rule.builtin;
    const msg = builtin
      ? `确定删除内置脱敏规则“${rule.name}”吗？删除后将不再参与脱敏，可通过“恢复内置规则”重新显示。`
      : `确定删除自定义脱敏规则“${rule.name}”吗？删除后全局与项目策略中的该规则引用会同步清理。`;
    const ok = await confirmDialog('删除脱敏规则', msg, '删除');
    if (!ok) return;
    try {
      const res = await api('/api/sensitive/rules/' + encodeURIComponent(rule.id), { method: 'DELETE' });
      if (res && Array.isArray(res.rules)) {
        rulesCatalog = res.rules.map(normalizeRule).filter(item => item.id);
      }
      toast('脱敏规则已删除', 'success');
      await loadSensitive();
      if (auditStats) await loadAudit(false);
    } catch (err) {
      toast(err.message || String(err), 'error');
    }
  }

  async function loadSensitive() {
    sensitiveError = '';
    try {
      const res = await api('/api/sensitive/rules');
      rulesCatalog = (res.rules || []).map(normalizeRule).filter(r => r.id);
      sensitiveGlobal = res.global || null;
      sensitiveLoaded = true;
    } catch (err) {
      sensitiveError = err.message || String(err);
      toast(sensitiveError, 'error');
    }
    try {
      const data = await api('/api/projects');
      sensitiveProjects = data.projects || [];
    } catch (err) {
      sensitiveProjects = App.state.projects || [];
    }
    renderSensitivePane();
  }

  function renderSensitivePane() {
    const pane = document.querySelector('.settings-pane[data-pane="sensitive"]');
    if (!pane) return;
    const global = sensitiveGlobal || {};
    const enabled = typeof global.sensitive_sanitize === 'boolean'
      ? global.sensitive_sanitize
      : (App.state.config ? App.state.config.sensitive_sanitize !== false : true);
    const sw = $('#cfg-sensitive-sanitize', pane);
    if (sw) sw.checked = enabled;
    const badge = $('#cfg-sensitive-badge', pane);
    if (badge) {
      badge.className = `badge ${enabled ? 'badge-green' : 'badge-red'}`;
      badge.textContent = enabled ? '已开启' : '已关闭';
    }
    const grid = $('#sensitive-rule-grid', pane);
    if (grid) {
      if (!rulesCatalog.length) {
        grid.innerHTML = sensitiveError
          ? `<div class="notice err">${esc(sensitiveError)}</div>`
          : `<div class="loading-line"><span class="spinner"></span>加载规则目录…</div>`;
      } else {
        let enabledIds;
        if (Array.isArray(global.rule_ids) && sensitiveLoaded) {
          enabledIds = new Set(global.rule_ids);
        } else if (App.state.config && Array.isArray(App.state.config.sensitive_rule_ids)) {
          enabledIds = new Set(App.state.config.sensitive_rule_ids);
        } else {
          enabledIds = new Set(rulesCatalog.map(r => r.id));
        }
        grid.innerHTML = rulesCatalog.map(r => {
          const checked = enabledIds.has(r.id);
          const kind = r.builtin
            ? `<span class="badge badge-gray rule-kind">${r.overridden ? '内置 · 已定制' : '内置'}</span>`
            : `<span class="badge badge-blue rule-kind">自定义</span>`;
          return `<div class="rule-item" data-rule-id="${esc(r.id)}">
            <label class="rule-check"><input type="checkbox" data-rule-id="${esc(r.id)}" ${checked ? 'checked' : ''} aria-label="启用 ${esc(r.name)}" /></label>
            <div class="rule-item-body">
              <div class="rule-item-head"><span class="rule-name">${esc(r.name)} ${kind}</span><span class="rule-id code-inline">${esc(r.id)}</span></div>
              ${r.desc ? `<div class="rule-desc">${esc(r.desc)}</div>` : ''}
              ${r.example ? `<div class="rule-example">${esc(r.example)}</div>` : ''}
              ${!r.builtin && r.pattern ? `<div class="rule-pattern">正则：<code>${esc(r.pattern)}</code> → <code>${esc(r.replacement || '[已脱敏]')}</code></div>` : ''}
            </div>
            <div class="rule-actions">
              <button type="button" class="btn btn-ghost btn-sm" data-rule-edit="${esc(r.id)}">编辑</button>
              <button type="button" class="btn btn-ghost btn-sm danger-text" data-rule-del="${esc(r.id)}">删除</button>
            </div>
          </div>`;
        }).join('');
      }
    }
    updateRuleCount();
    renderProjectPolicies();
  }

  function updateRuleCount() {
    const pane = document.querySelector('.settings-pane[data-pane="sensitive"]');
    const el = pane ? $('#sensitive-rule-count', pane) : null;
    if (!el) return;
    if (!rulesCatalog.length) { el.textContent = ''; return; }
    const checked = $$('.rule-item input[type="checkbox"]', pane).filter(cb => cb.checked).length;
    el.textContent = `已启用 ${checked} / ${rulesCatalog.length} 条规则`;
  }

  function collectRuleIds() {
    const pane = document.querySelector('.settings-pane[data-pane="sensitive"]');
    if (!pane) return null;
    const boxes = $$('.rule-item input[type="checkbox"]', pane);
    if (!boxes.length) return null;
    return boxes.filter(cb => cb.checked).map(cb => cb.dataset.ruleId);
  }

  async function saveGlobalSensitive(successMsg) {
    const pane = document.querySelector('.settings-pane[data-pane="sensitive"]');
    const sw = pane ? $('#cfg-sensitive-sanitize', pane) : null;
    const cfg = JSON.parse(JSON.stringify(App.state.config || { providers: [], active_provider_id: '' }));
    cfg.providers = cfg.providers || [];
    if (sw) cfg.sensitive_sanitize = !!sw.checked;
    const ids = collectRuleIds();
    if (ids) {
      cfg.sensitive_rule_ids = ids;
    } else if (!Array.isArray(cfg.sensitive_rule_ids)) {
      cfg.sensitive_rule_ids = null;
    }
    const next = normalizeConfig(await api('/api/config', { method: 'PUT', body: cfg }));
    App.state.config = next;
    renderSensitive();
    if (sensitiveGlobal) {
      sensitiveGlobal = Object.assign({}, sensitiveGlobal, {
        sensitive_sanitize: next.sensitive_sanitize !== false,
        rule_ids: ids || (Array.isArray(next.sensitive_rule_ids) ? next.sensitive_rule_ids : rulesCatalog.map(r => r.id)),
      });
    }
    if (successMsg) toast(successMsg, 'success');
    return next;
  }

  function renderProjectPolicies() {
    const pane = document.querySelector('.settings-pane[data-pane="sensitive"]');
    const list = pane ? $('#project-policy-list', pane) : null;
    if (!list) return;
    const projects = sensitiveProjects || [];
    if (!projects.length) {
      list.innerHTML = `<div class="hint">暂无测评项目；创建项目后可在此设置独立脱敏策略。</div>`;
      return;
    }
    list.innerHTML = projects.map(p => {
      const mode = p.sensitive_sanitize === true ? 'on' : (p.sensitive_sanitize === false ? 'off' : 'inherit');
      const customCount = Array.isArray(p.sensitive_rule_ids) ? p.sensitive_rule_ids.length : 0;
      const desc = mode === 'inherit'
        ? `继承全局${customCount ? ` · 自定义规则 ${customCount} 项` : ''}`
        : `${mode === 'on' ? '项目已开启' : '项目已关闭'}${customCount ? ` · 自定义规则 ${customCount} 项` : ' · 使用全局规则'}`;
      return `<div class="project-policy-row" data-id="${esc(p.id)}">
        <div class="project-policy-info">
          <div class="project-policy-name">${esc(p.name)}</div>
          <div class="hint">${desc}</div>
        </div>
        <select class="project-policy-mode" data-id="${esc(p.id)}" aria-label="${esc(p.name)} 脱敏模式">
          <option value="inherit" ${mode === 'inherit' ? 'selected' : ''}>继承全局</option>
          <option value="on" ${mode === 'on' ? 'selected' : ''}>开启</option>
          <option value="off" ${mode === 'off' ? 'selected' : ''}>关闭</option>
        </select>
      </div>`;
    }).join('');
    list.querySelectorAll('.project-policy-mode').forEach(sel => {
      sel.onchange = () => updateProjectPolicy(sel);
    });
  }

  async function updateProjectPolicy(sel) {
    const id = sel.dataset.id;
    const p = sensitiveProjects.find(x => x.id === id);
    if (!p) return;
    const mode = sel.value;
    const ruleIds = mode === 'inherit' ? [] : (Array.isArray(p.sensitive_rule_ids) ? p.sensitive_rule_ids : []);
    sel.disabled = true;
    try {
      const res = await api(`/api/projects/${encodeURIComponent(id)}/sensitive`, {
        method: 'PUT',
        body: { mode, rule_ids: ruleIds },
      });
      if (res && res.project) Object.assign(p, res.project);
      p.sensitive_sanitize = mode === 'on' ? true : (mode === 'off' ? false : null);
      if (mode === 'inherit') delete p.sensitive_rule_ids;
      App.state.projects = (App.state.projects || []).map(x => (x.id === id ? Object.assign({}, x, p) : x));
      renderProjectPolicies();
      const label = mode === 'on' ? '开启' : (mode === 'off' ? '关闭' : '继承全局');
      toast(`「${p.name}」脱敏策略已更新为${label}`, 'success');
    } catch (err) {
      toast(err.message, 'error');
      renderProjectPolicies();
    }
  }

  async function runSensitivePreview() {
    const input = $('#sensitive-preview-input');
    const out = $('#sensitive-preview-output');
    const statsEl = $('#sensitive-preview-stats');
    if (!input || !out || !statsEl) return;
    const text = input.value;
    if (!text.trim()) {
      toast('请输入需要预览的文本', 'error');
      input.focus();
      return;
    }
    const btn = $('#sensitive-preview-run');
    const body = { text };
    if (rulesCatalog.length) {
      const ids = collectRuleIds();
      if (ids) body.rule_ids = ids;
    }
    if (btn) { btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>转换中'; }
    try {
      const res = await api('/api/sensitive/preview', { method: 'POST', body });
      const stats = res.stats || {};
      const entries = Object.entries(stats).filter(([, v]) => Number(v) > 0).sort((a, b) => Number(b[1]) - Number(a[1]));
      const total = res.total != null ? Number(res.total) : entries.reduce((sum, [, v]) => sum + Number(v), 0);
      statsEl.innerHTML = total > 0
        ? `<span class="badge badge-gray">命中 ${fmtNum(total)} 处</span>` + entries.map(([k, v]) => `<span class="badge badge-gray">${esc(ruleLabel(k))} ${fmtNum(v)}</span>`).join('')
        : `<span class="badge badge-gray">未命中敏感信息</span>`;
      out.hidden = false;
      out.textContent = res.masked != null ? res.masked : text;
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = '预览脱敏效果'; }
    }
  }

  /* ---------------- Audit helpers ---------------- */

  function renderAuditProjectSelect() {
    const sel = $('#audit-project-filter');
    if (!sel) return;
    const cur = auditProjectId || sel.value || '';
    sel.innerHTML = `<option value="">全部项目</option>` + auditProjects.map(p => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
    sel.value = auditProjects.some(p => p.id === cur) ? cur : '';
    auditProjectId = sel.value;
  }

  function auditProjectName(pid) {
    if (!pid) return '—';
    const p = auditProjects.find(x => x.id === pid) || (App.state.projects || []).find(x => x.id === pid);
    return p ? p.name : pid;
  }

  function auditSourceLabel(source) {
    const src = String(source || '');
    if (src === 'llm_request') return '模型请求';
    if (src === 'evidence_prompt') return '证据提示词';
    if (src === 'remote_check') return '远程核查';
    if (src.startsWith('tool:')) return '工具输出 · ' + src.slice(5);
    if (src === 'tool') return '工具输出';
    return src || '脱敏事件';
  }

  function renderSanitizeDetail(e) {
    const entries = auditEventEntries(e);
    const blocks = entries.length ? entries.map(en => {
      const count = en.count ? ` <span class="muted">×${fmtNum(en.count)}</span>` : '';
      const samples = en.samples.length
        ? en.samples.map(s => `<div class="sanitize-sample">${esc(s)}</div>`).join('')
        : `<div class="hint">该规则未记录替换样例</div>`;
      return `<div class="sanitize-rule-block">
        <div class="sanitize-rule-title"><span class="badge badge-gray">${esc(ruleLabel(en.id))}</span>${count}</div>
        <div class="sanitize-rule-samples">${samples}</div>
      </div>`;
    }).join('') : `<div class="hint">该事件未记录具体替换样例（可能为旧版本审计记录）</div>`;
    return `<div class="sanitize-detail-item">
      <div class="sanitize-detail-head">
        <div class="flex gap-8 wrap" style="align-items:center">
          <span class="badge badge-blue">${esc(auditSourceLabel(e.source))}</span>
          <span class="hint">${esc(fmtTime(e.time))}</span>
          <span class="hint">项目：${esc(auditProjectName(e.project_id))}</span>
          ${e.session_id ? `<span class="hint">会话：${esc(e.session_id)}</span>` : ''}
        </div>
        <span class="badge badge-gray">命中 ${fmtNum(e.items || 0)} 项</span>
      </div>
      <div class="sanitize-detail-body">${blocks}</div>
    </div>`;
  }

  function renderAudit() {
    const s = auditStats || {};
    const toolCalls = Number(s.tool_calls || 0);
    const toolErrors = Number(s.tool_errors || 0);
    const toolAvg = Number(s.tool_avg_ms || 0);
    const sanitizeEvents = Number(s.sanitize_events || 0);
    const sanitizeItems = Number(s.sanitize_items || 0);
    const byRule = (s.sanitize_by_rule && typeof s.sanitize_by_rule === 'object') ? s.sanitize_by_rule : {};
    const ruleKindCount = Object.values(byRule).filter(v => Number(v) > 0).length;
    const remoteRuns = Number(s.remote_runs || 0);
    const remoteAssets = Number(s.remote_assets || 0);

    const chainBadge = $('#audit-chain-badge');
    const chainDetail = $('#audit-chain-detail');
    if (chainBadge && chainDetail) {
      const integ = auditIntegrity;
      if (!integ) {
        chainBadge.innerHTML = '<span class="badge badge-gray">未校验</span>';
        chainDetail.textContent = '点击右上角“刷新”可重新校验审计记录完整性。';
      } else if (integ.valid) {
        const hasChain = Number(integ.hashed || 0) > 0;
        chainBadge.innerHTML = `<span class="badge ${hasChain ? 'badge-green' : 'badge-gray'}">${hasChain ? '哈希链完整' : '暂无哈希记录'}</span>`;
        chainDetail.textContent = `${integ.message || '审计哈希链完整'}；记录总数 ${fmtNum(integ.total || 0)}，哈希校验 ${fmtNum(integ.hashed || 0)} 条，历史旧记录 ${fmtNum(integ.legacy || 0)} 条。`;
      } else {
        chainBadge.innerHTML = '<span class="badge badge-red">校验异常</span>';
        chainDetail.textContent = `${integ.message || '审计记录可能被篡改或删除'}${integ.broken_at ? '；异常事件：' + integ.broken_at : ''}`;
      }
    }

    const grid = $('#audit-stat-grid');
    if (grid) {
      const cards = [
        { label: '工具调用', value: fmtNum(toolCalls), foot: `错误 ${fmtNum(toolErrors)}` },
        { label: '平均耗时', value: `${toolAvg ? toolAvg.toFixed(1) : '0'} ms`, foot: '工具调用均值' },
        { label: '脱敏事件', value: fmtNum(sanitizeEvents), foot: `命中 ${fmtNum(sanitizeItems)} 项` },
        { label: '脱敏命中项', value: fmtNum(sanitizeItems), foot: `规则 ${fmtNum(ruleKindCount)} 类` },
        { label: '远程核查', value: fmtNum(remoteRuns), foot: `覆盖资产 ${fmtNum(remoteAssets)}` },
      ];
      grid.innerHTML = cards.map(c => `<div class="stat-card">
        <div class="stat-label">${esc(c.label)}</div>
        <div class="stat-value">${esc(c.value)}</div>
        <div class="stat-foot">${esc(c.foot)}</div>
      </div>`).join('');
    }

    const bars = $('#audit-rule-bars');
    if (bars) {
      const entries = Object.entries(byRule)
        .filter(([, v]) => Number(v) > 0)
        .sort((a, b) => Number(b[1]) - Number(a[1]));
      if (!entries.length) {
        bars.innerHTML = `<div class="hint">暂无脱敏规则命中记录</div>`;
      } else {
        const max = Math.max(...entries.map(([, v]) => Number(v)), 1);
        bars.innerHTML = entries.map(([id, count]) => {
          const val = Number(count);
          const pct = Math.max(2, Math.round((val / max) * 100));
          return `<div class="audit-bar-row">
            <span class="audit-bar-label" title="${esc(id)}">${esc(ruleLabel(id))}</span>
            <div class="audit-bar-track"><div class="audit-bar-fill" style="width:${pct}%"></div></div>
            <span class="audit-bar-count">${fmtNum(val)}</span>
          </div>`;
        }).join('');
      }
    }

    const sanitizeDetail = $('#audit-sanitize-detail');
    if (sanitizeDetail) {
      const events = Array.isArray(s.recent_sanitize) ? s.recent_sanitize : [];
      sanitizeDetail.innerHTML = events.length
        ? events.map(renderSanitizeDetail).join('')
        : `<div class="empty sm">暂无脱敏内容明细；触发对话、生成记录或远程核查后会自动记录具体替换内容。</div>`;
    }

    const toolTable = $('#audit-tool-table');
    if (toolTable) {
      const tools = Array.isArray(s.by_tool) ? s.by_tool.slice() : [];
      tools.sort((a, b) => Number(b.count || 0) - Number(a.count || 0));
      if (!tools.length) {
        toolTable.innerHTML = `<div class="empty sm">暂无工具调用记录</div>`;
      } else {
        toolTable.innerHTML = `<table class="audit-table">
          <thead><tr><th>工具</th><th>调用次数</th><th>错误</th><th>平均耗时</th></tr></thead>
          <tbody>${tools.map(t => `<tr>
            <td><span class="code-inline">${esc(t.name || '—')}</span></td>
            <td>${fmtNum(t.count || 0)}</td>
            <td>${Number(t.errors || 0) > 0 ? `<span class="badge badge-red">${fmtNum(t.errors)}</span>` : '<span class="muted">0</span>'}</td>
            <td>${Number(t.avg_ms || 0) ? `${Number(t.avg_ms).toFixed(1)} ms` : '—'}</td>
          </tr>`).join('')}</tbody>
        </table>`;
      }
    }

    const eventsTable = $('#audit-events-table');
    if (eventsTable) {
      const events = Array.isArray(s.recent_events) ? s.recent_events : [];
      if (!events.length) {
        eventsTable.innerHTML = `<div class="empty sm">暂无审计事件</div>`;
      } else {
        eventsTable.innerHTML = `<table class="audit-table">
          <thead><tr><th>时间</th><th>类型</th><th>名称 / 来源</th><th>项目</th><th>状态</th><th>耗时</th><th>规则命中</th></tr></thead>
          <tbody>${events.map((e, idx) => {
            const isSan = e.type === 'sanitize';
            const typeBadge = `<span class="badge badge-gray">${isSan ? '脱敏' : '工具调用'}</span>`;
            const name = isSan ? (e.source || '—') : (e.name || '—');
            const err = isErrorStatus(e.status);
            let statusBadge;
            if (isSan) {
              statusBadge = `<span class="badge badge-gray">命中 ${fmtNum(e.items || 0)} 项</span>`;
            } else if (!e.status) {
              statusBadge = '<span class="muted">—</span>';
            } else {
              statusBadge = `<span class="badge ${err ? 'badge-red' : 'badge-gray'}">${err ? '失败' : '成功'}</span>`;
            }
            const dur = e.duration_ms ? `${fmtNum(e.duration_ms)} ms` : '—';
            const rules = ruleSummary(e.rules);
            const expandable = isSan && auditEventEntries(e).length > 0;
            const caret = expandable ? `<span class="audit-caret audit-detail-toggle">详情 ▸</span>` : '';
            const row = `<tr${expandable ? ` class="audit-expand" data-audit-idx="${idx}" tabindex="0" aria-expanded="false" style="cursor:pointer"` : ''}>
              <td style="white-space:nowrap">${esc(fmtTime(e.time))}</td>
              <td>${typeBadge}</td>
              <td>${isSan ? esc(name) : `<span class="code-inline">${esc(name)}</span>`}${e.session_id ? `<div class="cell-sub">会话 ${esc(e.session_id)}</div>` : ''}</td>
              <td>${esc(auditProjectName(e.project_id))}</td>
              <td>${statusBadge}</td>
              <td style="white-space:nowrap">${dur}</td>
              <td>${rules ? esc(rules) : '<span class="muted">—</span>'}${caret}</td>
            </tr>`;
            if (!expandable) return row;
            return row + `<tr class="audit-detail" data-audit-idx="${idx}" hidden>
              <td colspan="7" style="white-space:normal;background:#fafafa">${auditEventDetail(e)}</td>
            </tr>`;
          }).join('')}</tbody>
        </table>`;
        const toggle = tr => {
          if (!tr || !tr.classList.contains('audit-expand')) return;
          const detail = tr.nextElementSibling;
          if (!detail || !detail.classList.contains('audit-detail')) return;
          const open = detail.hidden;
          detail.hidden = !open;
          tr.setAttribute('aria-expanded', open ? 'true' : 'false');
          const c = tr.querySelector('.audit-caret');
          if (c) c.textContent = open ? '收起 ▾' : '详情 ▸';
        };
        eventsTable.onclick = ev => toggle(ev.target.closest('tr.audit-expand'));
        eventsTable.onkeydown = ev => {
          if (ev.key !== 'Enter' && ev.key !== ' ') return;
          const tr = ev.target.closest('tr.audit-expand');
          if (!tr) return;
          ev.preventDefault();
          toggle(tr);
        };
      }
    }
  }

  async function ensureSensitiveRuleCatalog() {
    if (rulesCatalog.length || !App.hasPerm('sensitive')) return;
    try {
      const res = await api('/api/sensitive/rules');
      rulesCatalog = (res.rules || []).map(normalizeRule).filter(r => r.id);
      if (res.global) sensitiveGlobal = Object.assign({}, res.global);
    } catch (err) { /* ignore: audit page still works with rule IDs */ }
  }

  async function loadAudit(reloadProjects) {
    const sel = $('#audit-project-filter');
    if (reloadProjects || !auditProjects.length) {
      try {
        const data = await api('/api/projects');
        auditProjects = data.projects || [];
      } catch (err) {
        auditProjects = App.state.projects || [];
      }
      renderAuditProjectSelect();
    }
    const grid = $('#audit-stat-grid');
    if (grid) grid.innerHTML = `<div class="loading-line"><span class="spinner"></span>加载统计…</div>`;
    try {
      const q = auditProjectId ? `?project_id=${encodeURIComponent(auditProjectId)}` : '';
      const [stats, integrity] = await Promise.all([
        api('/api/audit/stats' + q),
        api('/api/audit/verify').catch(() => null),
      ]);
      auditStats = stats || {};
      auditIntegrity = integrity || null;
      renderAudit();
    } catch (err) {
      toast(err.message, 'error');
      if (grid) grid.innerHTML = `<div class="notice err">${esc(err.message)}</div>`;
      const bars = $('#audit-rule-bars');
      if (bars) bars.innerHTML = `<div class="hint">统计加载失败</div>`;
    }
  }

  /* ---------------- Settings page ---------------- */

  App.pages.settings = async function (view) {
    const tabAllowed = tab => tab === 'model' ? App.hasPerm('model_config') : (tab === 'sensitive' ? App.hasPerm('sensitive') : (tab === 'audit' ? App.hasPerm('audit') : false));
    const allowedTabs = ['model', 'sensitive', 'audit'].filter(tabAllowed);
    if (!allowedTabs.length) {
      toast('当前账号无系统设置权限', 'info');
      location.hash = '#/dashboard';
      return;
    }
    rulesCatalog = [];
    sensitiveGlobal = null;
    sensitiveProjects = [];
    sensitiveLoaded = false;
    sensitiveError = '';
    auditStats = null;
    auditIntegrity = null;
    auditProjects = [];
    auditProjectId = '';

    view.innerHTML = `
      <div class="page-head">
        <div><h2>系统设置</h2></div>
        <div class="page-actions" id="settings-model-actions">
          <button class="btn" id="prov-refresh">刷新</button>
          <button class="btn btn-primary" id="prov-add">+ 添加模型</button>
        </div>
      </div>
      <div class="settings-tabs" role="tablist" aria-label="系统设置分类">
        <button type="button" class="settings-tab active" data-tab="model" role="tab" aria-selected="true">模型配置</button>
        <button type="button" class="settings-tab" data-tab="sensitive" role="tab" aria-selected="false">脱敏网关</button>
        <button type="button" class="settings-tab" data-tab="audit" role="tab" aria-selected="false">审计统计</button>
      </div>

      <div class="settings-pane active" data-pane="model">
        <div class="card-grid" id="providers-grid"></div>
        <div class="card section-card">
          <div class="card-head"><div><div class="card-title">补充系统提示词</div></div><button class="btn btn-primary btn-sm" id="sp-save">保存</button></div>
          <div class="card-body">
            <textarea id="sp-extra" rows="4" placeholder="可选：统一口径或输出偏好"></textarea>
          </div>
        </div>
      </div>

      <div class="settings-pane" data-pane="sensitive" style="display:none">
        <div class="card">
          <div class="card-body settings-sensitive-top">
            <label class="checkbox settings-global-switch">
              <input type="checkbox" id="cfg-sensitive-sanitize" checked />
              <span><strong>全局脱敏</strong></span>
            </label>
            <span class="badge badge-green" id="cfg-sensitive-badge">已开启</span>
            <div class="gateway-flow">
              <span>本地资产</span><i>→</i><span>网关别名 <code>host-xxx / user-xxx / cred-xxx</code></span><i>→</i><span>AI 仅见别名</span><i>→</i><span>本地解析执行</span><i>→</i><span>输出脱敏</span>
            </div>
          </div>
        </div>

        <div class="card section-card">
          <div class="card-head">
            <div><div class="card-title">脱敏规则</div></div>
            <div class="flex gap-8 wrap">
              <span class="hint" id="sensitive-rule-count"></span>
              <button class="btn btn-ghost btn-sm" type="button" data-rule-preset="all">全部</button>
              <button class="btn btn-ghost btn-sm" type="button" data-rule-preset="cred">凭据与 IP</button>
              <button class="btn btn-ghost btn-sm" type="button" data-rule-preset="privacy">个人隐私</button>
              <button class="btn btn-sm" id="sensitive-rule-add" type="button">+ 新增规则</button>
              <button class="btn btn-ghost btn-sm" id="sensitive-rules-restore" type="button" title="恢复被删除的内置规则以及名称/说明修改">恢复内置规则</button>
              <button class="btn btn-primary btn-sm" id="sensitive-rules-save">保存</button>
            </div>
          </div>
          <div class="card-body">
            <div class="rule-grid" id="sensitive-rule-grid"><div class="loading-line"><span class="spinner"></span>加载规则…</div></div>
          </div>
        </div>

        <div class="card section-card">
          <div class="card-head"><div><div class="card-title">规则预览</div></div><button class="btn btn-primary btn-sm" id="sensitive-preview-run">预览</button></div>
          <div class="card-body">
            <textarea id="sensitive-preview-input" rows="3" placeholder="粘贴待转换文本"></textarea>
            <div class="sensitive-preview-stats" id="sensitive-preview-stats"></div>
            <pre class="sensitive-preview" id="sensitive-preview-output" hidden></pre>
          </div>
        </div>

        <div class="card section-card">
          <div class="card-head"><div><div class="card-title">项目策略</div></div></div>
          <div class="card-body">
            <div class="project-policy-list" id="project-policy-list"><div class="loading-line"><span class="spinner"></span>加载项目…</div></div>
          </div>
        </div>
      </div>

      <div class="settings-pane" data-pane="audit" style="display:none">
        <div class="card">
          <div class="card-head">
            <div><div class="card-title">审计统计</div></div>
            <div class="flex gap-8">
              <select id="audit-project-filter" style="width:200px" aria-label="审计项目筛选"></select>
              <button class="btn btn-sm" id="audit-refresh">刷新</button>
            </div>
          </div>
          <div class="card-body">
            <div class="audit-stat-grid stats-grid" id="audit-stat-grid"></div>
          </div>
        </div>
        <div class="card section-card">
          <div class="card-head">
            <div><div class="card-title">审计完整性校验</div><div class="card-sub">基于 SHA-256 哈希链校验审计事件是否被篡改、删除或插入</div></div>
            <div id="audit-chain-badge"></div>
          </div>
          <div class="card-body"><div id="audit-chain-detail" class="hint">加载校验结果…</div></div>
        </div>
        <div class="card section-card">
          <div class="card-head"><div><div class="card-title">脱敏规则分布</div></div></div>
          <div class="card-body"><div class="audit-bars" id="audit-rule-bars"></div></div>
        </div>
        <div class="card section-card">
          <div class="card-head">
            <div><div class="card-title">脱敏内容明细</div><div class="card-sub">展示最近脱敏记录的具体替换前后内容，便于核对规则是否符合预期</div></div>
          </div>
          <div class="card-body"><div class="sanitize-detail-list" id="audit-sanitize-detail"></div></div>
        </div>
        <div class="card section-card">
          <div class="card-head"><div><div class="card-title">工具调用</div></div></div>
          <div class="card-body tight"><div class="table-wrap" id="audit-tool-table"></div></div>
        </div>
        <div class="card section-card">
          <div class="card-head"><div><div class="card-title">最近事件</div></div></div>
          <div class="card-body tight"><div class="table-wrap" id="audit-events-table"></div></div>
        </div>
      </div>`;

    $$('.settings-tab', view).forEach(btn => {
      if (!tabAllowed(btn.dataset.tab)) btn.classList.add('perm-hidden');
    });
    $$('.settings-pane', view).forEach(pane => {
      if (!tabAllowed(pane.dataset.pane)) {
        pane.classList.remove('active');
        pane.style.display = 'none';
      }
    });
    const syncTabs = tab => {
      $$('.settings-tab', view).forEach(btn => {
        const on = btn.dataset.tab === tab;
        btn.classList.toggle('active', on);
        btn.setAttribute('aria-selected', on ? 'true' : 'false');
      });
      $$('.settings-pane', view).forEach(pane => {
        const on = pane.dataset.pane === tab;
        if (on && !tabAllowed(tab)) return;
        pane.classList.toggle('active', on);
        pane.style.display = on ? '' : 'none';
      });
      const actions = $('#settings-model-actions', view);
      if (actions) actions.style.display = (tab === 'model' && tabAllowed('model')) ? '' : 'none';
    };

    const activateTab = async tab => {
      App.state.settingsTab = tab;
      syncTabs(tab);
      if (tab === 'sensitive') {
        if (!sensitiveLoaded) await loadSensitive();
        else renderSensitivePane();
      } else if (tab === 'audit') {
        await ensureSensitiveRuleCatalog();
        await loadAudit(true);
      }
    };

    $$('.settings-tab', view).forEach(btn => {
      btn.onclick = () => {
        const tab = btn.dataset.tab;
        if (tab === App.state.settingsTab) {
          if (tab === 'model') return;
          if (tab === 'sensitive' && sensitiveLoaded) return;
          if (tab === 'audit' && auditStats) return;
        }
        activateTab(tab).catch(err => toast(err.message || String(err), 'error'));
      };
    });

    $('#prov-add', view).onclick = () => openProviderModal(null);
    $('#prov-refresh', view).onclick = async () => { await loadConfig(); toast('配置已刷新', 'info', 1600); };
    $('#sp-save', view).onclick = async () => {
      const btn = $('#sp-save', view);
      btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
      try {
        const cfg = JSON.parse(JSON.stringify(App.state.config || { providers: [], active_provider_id: '' }));
        cfg.system_prompt_extra = $('#sp-extra', view).value;
        const next = normalizeConfig(await api('/api/config', { method: 'PUT', body: cfg }));
        App.state.config = next;
        toast('补充系统提示词已保存', 'success');
      } catch (err) { toast(err.message, 'error'); }
      finally { btn.disabled = false; btn.textContent = '保存提示词'; }
    };

    const sens = $('#cfg-sensitive-sanitize', view);
    if (sens) {
      sens.onchange = async () => {
        const wanted = !!sens.checked;
        sens.disabled = true;
        try {
          await saveGlobalSensitive(wanted ? '全局敏感信息转换已开启' : '全局敏感信息转换已关闭');
          renderSensitivePane();
        } catch (err) {
          toast(err.message, 'error');
          renderSensitive();
        } finally {
          sens.disabled = false;
        }
      };
    }
    const ruleGrid = $('#sensitive-rule-grid', view);
    if (ruleGrid) {
      ruleGrid.addEventListener('change', updateRuleCount);
      ruleGrid.addEventListener('click', e => {
        const editBtn = e.target.closest('[data-rule-edit]');
        if (editBtn) {
          e.preventDefault();
          const rule = rulesCatalog.find(r => r.id === editBtn.dataset.ruleEdit);
          if (rule) openSensitiveRuleModal(rule);
          return;
        }
        const delBtn = e.target.closest('[data-rule-del]');
        if (delBtn) {
          e.preventDefault();
          const rule = rulesCatalog.find(r => r.id === delBtn.dataset.ruleDel);
          if (rule) deleteSensitiveRule(rule);
        }
      });
    }
    const sensitiveRuleAdd = $('#sensitive-rule-add', view);
    if (sensitiveRuleAdd) sensitiveRuleAdd.onclick = () => openSensitiveRuleModal(null);
    const sensitiveRulesRestore = $('#sensitive-rules-restore', view);
    if (sensitiveRulesRestore) {
      sensitiveRulesRestore.onclick = async () => {
        const ok = await confirmDialog('恢复内置脱敏规则', '确定恢复被删除的内置规则，并清除内置规则的名称/说明/示例定制吗？自定义规则不受影响。', '恢复默认');
        if (!ok) return;
        try {
          const res = await api('/api/sensitive/rules/restore', { method: 'POST' });
          if (res && Array.isArray(res.rules)) rulesCatalog = res.rules.map(normalizeRule).filter(r => r.id);
          toast('内置脱敏规则已恢复', 'success');
          await loadSensitive();
        } catch (err) { toast(err.message || String(err), 'error'); }
      };
    }
    $$('[data-rule-preset]', view).forEach(btn => {
      btn.onclick = () => {
        const sets = {
          all: null,
          cred: ['private_key', 'credentials', 'url_credentials', 'bearer_jwt', 'ip_address'],
          privacy: ['id_card', 'mobile', 'bank_card'],
        };
        const ids = sets[btn.dataset.rulePreset];
        $$('.rule-item input[type="checkbox"]', view).forEach(cb => {
          cb.checked = ids === null ? true : ids.includes(cb.dataset.ruleId);
        });
        updateRuleCount();
      };
    });
    $('#sensitive-rules-save', view).onclick = async () => {
      const btn = $('#sensitive-rules-save', view);
      btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
      try {
        await saveGlobalSensitive('脱敏规则已保存');
        renderSensitivePane();
      } catch (err) { toast(err.message, 'error'); }
      finally { btn.disabled = false; btn.textContent = '保存规则'; }
    };
    $('#sensitive-preview-run', view).onclick = runSensitivePreview;

    $('#audit-project-filter', view).onchange = e => {
      auditProjectId = e.target.value;
      loadAudit(false).catch(err => toast(err.message, 'error'));
    };
    $('#audit-refresh', view).onclick = async () => {
      await loadAudit(true);
      toast('审计统计已刷新', 'info', 1600);
    };

    if (tabAllowed('model')) {
      await loadConfig();
    } else if (tabAllowed('sensitive')) {
      App.state.config = normalizeConfig(await api('/api/runtime-config'));
    }
    const savedTab = App.state.settingsTab;
    const initialTab = allowedTabs.includes(savedTab) ? savedTab : allowedTabs[0];
    await activateTab(initialTab);
  };
})();
