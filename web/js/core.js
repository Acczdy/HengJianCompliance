/* global window, document, fetch, FormData, AbortController */
const App = window.App = window.App || {};
App.pages = App.pages || {};
App.state = {
  route: 'dashboard',
  config: null,
  stats: null,
  standards: [],
  evidence: [],
  projects: [],
  sessions: [],
  skills: [],
  mcp: [],
  settingsTab: 'model',
  auth: null,
  chat: {
    sessionId: null, session: null, messages: [], busy: false,
    controller: null, current: null, streaming: false, loading: false,
    pendingStart: null, graphOpen: false,
  },
  std: {
    selectedId: null, standard: null, records: {}, filter: '', typeFilter: '', loading: false, extracting: false,
    listPage: 1, listSize: 20, indPage: 1, indSize: 20,
  },
  assess: {
    projectId: '', project: null, standardId: '', standard: null, records: [], docIds: [], topK: 8, onlyMissing: false,
    generating: false, controller: null, progress: { total: 0, done: 0, ok: 0, fail: 0, current: '' }, logs: [],
    listPage: 1, listSize: 20,
  },
  reports: {
    projectId: '', standardId: '', templateId: '', reports: [], templates: [],
    reportsPage: 1, reportsSize: 20, templatesPage: 1, templatesSize: 20,
  },
  evSearch: { query: '', hits: null, loading: false, sourceFilter: '', page: 1, pageSize: 20 },
  bench: null,
};

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function fmtDate(s) {
  if (!s) return '—';
  const d = new Date(s);
  if (isNaN(d.getTime())) return String(s);
  const p = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}
function fmtNum(n) { return Number(n || 0).toLocaleString('zh-CN'); }
function fmtSize(n) {
  n = Number(n || 0);
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
  return (n / 1024 / 1024).toFixed(1) + ' MB';
}
function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

/* ---------------- Pagination (shared, neutral markup) ---------------- */
const PAGER_SIZES = [10, 20, 50];

function normPageSize(size, fallback = 20) {
  const n = Math.floor(Number(size));
  return Number.isFinite(n) && n > 0 ? n : fallback;
}
function pageCount(total, size) {
  const t = Math.max(0, Number(total) || 0);
  return Math.max(1, Math.ceil(t / normPageSize(size)));
}
function clampPage(page, pages) {
  const p = Math.floor(Number(page) || 1);
  const max = Math.max(1, Math.floor(Number(pages) || 1));
  return Math.min(Math.max(1, p), max);
}
function pageMeta(total, page, size) {
  const t = Math.max(0, Number(total) || 0);
  const sz = normPageSize(size);
  const pages = pageCount(t, sz);
  const p = clampPage(page, pages);
  return {
    page: p,
    pages,
    total: t,
    size: sz,
    start: t ? (p - 1) * sz + 1 : 0,
    end: Math.min(t, p * sz),
  };
}
function pageSlice(items, page, size) {
  const list = Array.isArray(items) ? items : [];
  const sz = normPageSize(size);
  const meta = pageMeta(list.length, page, sz);
  const from = (meta.page - 1) * sz;
  return list.slice(from, from + sz);
}
function pagerHtml(page, pages, total, size, opts = {}) {
  const t = Math.max(0, Number(total) || 0);
  if (!t) return '';
  const sz = normPageSize(size);
  const pgs = Math.max(1, Number(pages) || pageCount(t, sz));
  const p = clampPage(page, pgs);
  if (t <= sz || pgs <= 1) {
    // Single page: hide navigation controls, keep a compact total count.
    return `<div class="pager pager-compact" role="navigation" aria-label="分页"><span class="pager-total">共 ${t} 项</span></div>`;
  }
  const sizes = (Array.isArray(opts.sizes) && opts.sizes.length ? opts.sizes : PAGER_SIZES)
    .map(n => normPageSize(n, 20))
    .filter((n, i, arr) => arr.indexOf(n) === i && n > 0);
  if (sizes.indexOf(sz) < 0) sizes.push(sz);
  sizes.sort((a, b) => a - b);
  const sizeOptions = sizes.map(n => `<option value="${n}" ${n === sz ? 'selected' : ''}>${n} 条/页</option>`).join('');
  return `<div class="pager" role="navigation" aria-label="分页">
    <span class="pager-total">共 ${t} 项</span>
    <div class="pager-controls">
      <button type="button" class="pager-btn" data-pager-action="prev" ${p <= 1 ? 'disabled' : ''}>上一页</button>
      <span class="pager-page">第 ${p} / ${pgs} 页</span>
      <button type="button" class="pager-btn" data-pager-action="next" ${p >= pgs ? 'disabled' : ''}>下一页</button>
      <select class="pager-size" data-pager-size aria-label="每页条数">${sizeOptions}</select>
    </div>
  </div>`;
}
function bindPager(container, opts = {}) {
  if (typeof container === 'string') container = document.getElementById(container);
  if (!container) return;
  const size = normPageSize(opts.size);
  const totalPages = Math.max(1, Number(opts.pages) || pageCount(opts.total, size));
  const cur = clampPage(opts.page, totalPages);
  container.querySelectorAll('.pager-btn[data-pager-action]').forEach(btn => {
    const action = btn.dataset.pagerAction;
    btn.disabled = action === 'prev' ? cur <= 1 : cur >= totalPages;
    btn.onclick = () => {
      if (btn.disabled) return;
      const next = action === 'prev' ? cur - 1 : cur + 1;
      if (next < 1 || next > totalPages || next === cur) return;
      if (typeof opts.onChange === 'function') opts.onChange(next, cur);
    };
  });
  container.querySelectorAll('.pager-size').forEach(sel => {
    sel.onchange = () => {
      const nextSize = normPageSize(sel.value, size);
      if (nextSize === size) return;
      if (typeof opts.onSize === 'function') opts.onSize(nextSize, cur);
    };
  });
}
App.pageSlice = pageSlice;
App.pageMeta = pageMeta;
App.pagerHtml = pagerHtml;
App.bindPager = bindPager;

function conclusionBadge(c) {
  const cls = { '符合': 'badge-green', '部分符合': 'badge-yellow', '不符合': 'badge-red', '不适用': 'badge-gray' }[c] || 'badge-gray';
  return `<span class="badge ${cls}">${esc(c || '未评估')}</span>`;
}
function riskBadge(r) {
  const cls = { '高': 'badge-red', '中': 'badge-yellow', '低': 'badge-green' }[r] || 'badge-gray';
  return `<span class="badge ${cls}">${esc(r || '—')}</span>`;
}
function sourceBadge(s) {
  const map = { ai: ['badge-blue', 'AI 解析'], rule: ['badge-gray', '规则解析'], manual: ['badge-purple', '手动添加'], builtin: ['badge-blue', '内置'] };
  const [cls, label] = map[s] || ['badge-gray', s || '未知'];
  return `<span class="badge ${cls}">${label}</span>`;
}
const STANDARD_TYPES = ['国家标准', '行业标准', '法律法规', '自定义标准'];

function standardTypeOf(s) {
  if (!s) return '自定义标准';
  if (s.standard_type) return s.standard_type;
  return s.builtin ? '国家标准' : '自定义标准';
}
function standardTypeBadge(s) {
  const t = standardTypeOf(s);
  const cls = { '国家标准': 'badge-blue', '行业标准': 'badge-purple', '法律法规': 'badge-green', '自定义标准': 'badge-gray' }[t] || 'badge-gray';
  return `<span class="badge ${cls}">${esc(t)}</span>`;
}
function standardOptionLabel(s) {
  if (!s) return '';
  return `【${standardTypeOf(s)}】${s.name || s.filename || s.id || ''}${s.builtin ? '（内置）' : ''}`;
}
function evidenceSourceLabel(src) {
  return ({ chat: '对话上传', project: '项目上传', material_library: '材料库', remote_check: '远程核查', '': '未标注来源' })[src || ''] || src;
}
function evidenceSourceBadge(d) {
  const src = (d && d.source) || '';
  const cls = { chat: 'badge-purple', project: 'badge-blue', material_library: 'badge-gray', remote_check: 'badge-teal' }[src] || 'badge-gray';
  return `<span class="badge ${cls}">${esc(evidenceSourceLabel(src))}</span>`;
}

/* ---------------- Asset assessment helpers ---------------- */
const ASSESSMENT_STATUSES = ['未测评', '测评中', '符合', '部分符合', '不符合', '测评异常'];
function assessmentStatusBadge(status) {
  const s = status || '未测评';
  const cls = {
    '未测评': 'badge-gray',
    '测评中': 'badge-blue',
    '符合': 'badge-green',
    '部分符合': 'badge-yellow',
    '不符合': 'badge-red',
    '测评异常': 'badge-purple',
  }[s] || 'badge-gray';
  const label = s === '测评中' ? `<span class="mini-spin"></span>${esc(s)}` : esc(s);
  return `<span class="badge ${cls}">${label}</span>`;
}
function checkStatusBadge(status) {
  const map = {
    pass: ['badge-green', '通过'],
    ok: ['badge-green', '通过'],
    warn: ['badge-yellow', '警告'],
    warning: ['badge-yellow', '警告'],
    fail: ['badge-red', '失败'],
    failed: ['badge-red', '失败'],
    error: ['badge-purple', '异常'],
    info: ['badge-blue', '信息'],
    pending: ['badge-gray', '待执行'],
    running: ['badge-blue', '核查中'],
  };
  const [cls, label] = map[status] || ['badge-gray', status || '未知'];
  const spin = status === 'running' ? '<span class="mini-spin"></span>' : '';
  return `<span class="badge ${cls}">${spin}${esc(label)}</span>`;
}

function protocolLabel(p) {
  return ({ openai: 'OpenAI Chat Completions', 'openai-responses': 'OpenAI Responses', anthropic: 'Anthropic Messages' })[p] || p || 'OpenAI 兼容';
}

/* ---------------- API ---------------- */
async function api(path, opts = {}) {
  const init = { method: opts.method || 'GET', headers: {} };
  if (opts.body !== undefined) {
    if (opts.body instanceof FormData) {
      init.body = opts.body;
    } else {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
    }
  }
  const res = await fetch(path, init);
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch (e) { data = { raw: text }; }
  if (res.status === 401 && !String(path).startsWith('/api/auth') && !App.authRedirecting) {
    App.authRedirecting = true;
    if (App.showAuth) App.showAuth();
  }
  if (!res.ok) throw new Error(data.error || data.message || data.raw || `请求失败 (${res.status})`);
  return data;
}

async function streamSSE(url, body, onEvent, signal) {
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Accept': 'text/event-stream' },
    body: JSON.stringify(body),
    signal,
  });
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
      try { onEvent(JSON.parse(payload)); } catch (e) { console.warn('SSE parse error', payload, e); }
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

/* ---------------- Toast ---------------- */
function toast(msg, type = 'info', ms = 3600) {
  const root = document.getElementById('toast-root');
  if (!root) return;
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = msg;
  root.appendChild(el);
  setTimeout(() => { el.style.opacity = '0'; el.style.transform = 'translateY(-6px)'; el.style.transition = 'all .2s'; setTimeout(() => el.remove(), 220); }, ms);
}

/* ---------------- Modal ---------------- */
let modalCloseHook = null;

function openModal({ title, html, footer = '', wide = false, xl = false, onMount = null, onClose = null }) {
  const root = document.getElementById('modal-root');
  if (!root) return null;
  root.innerHTML = `
    <div class="modal-backdrop"></div>
    <div class="modal ${wide ? 'wide' : ''} ${xl ? 'xl' : ''}" role="dialog" aria-modal="true">
      <div class="modal-head"><h3>${esc(title || '')}</h3><button class="modal-close" aria-label="关闭">×</button></div>
      <div class="modal-body">${html || ''}</div>
      ${footer ? `<div class="modal-foot">${footer}</div>` : ''}
    </div>`;
  root.classList.remove('hidden');
  modalCloseHook = onClose || null;
  $('.modal-close', root).onclick = () => closeModal();
  $('.modal-backdrop', root).onclick = () => closeModal();
  if (onMount) onMount(root);
  return root;
}

function closeModal(result) {
  const root = document.getElementById('modal-root');
  if (!root) return;
  root.classList.add('hidden');
  root.innerHTML = '';
  const hook = modalCloseHook;
  modalCloseHook = null;
  if (hook) { try { hook(result); } catch (e) { console.error(e); } }
}

function confirmDialog(title, message, okText = '确认', danger = true) {
  return new Promise(resolve => {
    openModal({
      title,
      html: `<div class="notice ${danger ? 'err' : ''}">${esc(message)}</div>`,
      footer: `<button class="btn" id="cf-cancel">取消</button><button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" id="cf-ok">${esc(okText)}</button>`,
      onMount(root) {
        $('#cf-cancel', root).onclick = () => closeModal(false);
        $('#cf-ok', root).onclick = () => closeModal(true);
      },
      onClose(v) { resolve(v === true); },
    });
  });
}

/* ---------------- Markdown ---------------- */
function sanitizeUrl(u) {
  u = String(u || '').trim();
  if (/^https?:\/\//i.test(u) || /^mailto:/i.test(u)) return esc(u);
  return '#';
}
function inlineMd(s) {
  s = s.replace(/`([^`]+)`/g, (m, c) => `<code>${c}</code>`);
  s = s.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  s = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, t, u) => `<a href="${sanitizeUrl(u)}" target="_blank" rel="noopener">${t}</a>`);
  return s;
}
function renderMarkdown(src) {
  if (!src) return '';
  let text = String(src).replace(/\r\n/g, '\n');
  const codeBlocks = [];
  text = text.replace(/```([^\n]*)\n?([\s\S]*?)```/g, (m, lang, code) => {
    const idx = codeBlocks.length;
    const language = String(lang || '').trim() || 'code';
    codeBlocks.push(`<div class="code-block"><div class="code-block-head"><span class="code-lang">${esc(language)}</span><button type="button" class="code-copy-btn" data-copy-code>复制</button></div><pre class="code-scroll"><code>${esc(code.replace(/\n$/, ''))}</code></pre></div>`);
    return `@@CODEBLOCK${idx}@@`;
  });
  text = esc(text);
  const lines = text.split('\n');
  const out = [];
  let i = 0;
  const isBlank = l => !l || !l.trim();
  const isBlockStart = l => /^(#{1,4})\s+/.test(l) || /^\s*([-*]|\d+\.)\s+/.test(l) || /^&gt;\s?/.test(l) || /^@@CODEBLOCK\d+@@$/.test(l.trim()) || /^---+$/.test(l.trim());
  const splitRow = l => l.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(c => c.trim());

  while (i < lines.length) {
    const line = lines[i];
    if (isBlank(line)) { i++; continue; }
    const trimmed = line.trim();

    const cm = trimmed.match(/^@@CODEBLOCK(\d+)@@$/);
    if (cm) { out.push(codeBlocks[Number(cm[1])] || ''); i++; continue; }

    const hm = line.match(/^(#{1,4})\s+(.*)$/);
    if (hm) {
      const level = hm[1].length;
      const heading = hm[2].trim();
      const cls = /结论|评估结果|总结/.test(heading) ? ' class="md-conclusion-heading"' : '';
      out.push(`<h${level}${cls}>${inlineMd(heading)}</h${level}>`);
      i++;
      continue;
    }

    if (/^---+$/.test(trimmed)) { out.push('<hr/>'); i++; continue; }

    if (/^\s*([-*]|\d+\.)\s+/.test(line)) {
      const ordered = /^\s*\d+\.\s+/.test(line);
      const items = [];
      while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i])) {
        items.push(lines[i].replace(/^\s*([-*]|\d+\.)\s+/, ''));
        i++;
      }
      const tag = ordered ? 'ol' : 'ul';
      out.push(`<${tag}>${items.map(it => `<li>${inlineMd(it)}</li>`).join('')}</${tag}>`);
      continue;
    }

    if (/^&gt;\s?/.test(line)) {
      const q = [];
      while (i < lines.length && /^&gt;\s?/.test(lines[i])) {
        q.push(lines[i].replace(/^&gt;\s?/, ''));
        i++;
      }
      out.push(`<blockquote>${q.map(x => inlineMd(x)).join('<br/>')}</blockquote>`);
      continue;
    }

    if (trimmed.includes('|') && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}/.test(lines[i + 1])) {
      const head = splitRow(lines[i]);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].trim() && lines[i].includes('|')) {
        rows.push(splitRow(lines[i]));
        i++;
      }
      out.push(`<div class="md-table-wrap"><table><thead><tr>${head.map(h => `<th>${inlineMd(h)}</th>`).join('')}</tr></thead><tbody>${rows.map(r => `<tr>${r.map(c => `<td>${inlineMd(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`);
      continue;
    }

    const para = [line];
    i++;
    while (i < lines.length && !isBlank(lines[i]) && !isBlockStart(lines[i]) && !(lines[i].trim().includes('|') && i + 1 < lines.length && /^\s*\|?\s*:?-{2,}/.test(lines[i + 1]))) {
      para.push(lines[i]);
      i++;
    }
    out.push(`<p>${para.map(x => inlineMd(x)).join('<br/>')}</p>`);
  }
  return out.join('\n');
}

/* ---------------- Drag & drop / upload helpers ---------------- */
function bindDropzone(el, onFiles) {
  if (!el) return;
  let depth = 0;
  el.addEventListener('dragenter', e => { e.preventDefault(); depth++; el.classList.add('drag'); });
  el.addEventListener('dragover', e => { e.preventDefault(); });
  el.addEventListener('dragleave', e => { e.preventDefault(); depth--; if (depth <= 0) { depth = 0; el.classList.remove('drag'); } });
  el.addEventListener('drop', e => {
    e.preventDefault(); depth = 0; el.classList.remove('drag');
    const files = Array.from(e.dataTransfer.files || []);
    if (files.length) onFiles(files);
  });
  el.addEventListener('click', () => {
    const input = el.querySelector('input[type=file]');
    if (input) input.click();
  });
}

/* ---------------- Status ---------------- */
async function updateStatus() {
  try {
    const [health, stats] = await Promise.all([api('/api/health'), api('/api/stats')]);
    App.state.stats = stats;
    App.state.health = health;
    const dot = document.getElementById('status-dot');
    const prov = document.getElementById('status-provider');
    const model = document.getElementById('status-model');
    const sm = document.getElementById('status-stats');
    const top = document.getElementById('top-model');
    if (health.provider) {
      if (dot) dot.className = 'dot ok';
      if (prov) prov.textContent = health.provider;
      if (model) model.textContent = health.model || '';
      if (top) top.textContent = `${health.provider} · ${health.model || ''}`;
    } else {
      if (dot) dot.className = 'dot warn';
      if (prov) prov.textContent = '未配置模型';
      if (model) model.textContent = '请前往“系统设置”添加';
      if (top) top.textContent = '未配置模型';
    }
    if (sm) sm.textContent = `标准 ${stats.standards} · 材料 ${stats.evidence_docs} · 记录 ${stats.records}`;
  } catch (e) {
    const dot = document.getElementById('status-dot');
    if (dot) dot.className = 'dot';
    const prov = document.getElementById('status-provider');
    if (prov) prov.textContent = '服务连接失败';
  }
}
App.refreshStatus = updateStatus;

/* ---------------- Router ---------------- */
App.meta = {
  dashboard: { title: '工作台', subtitle: '开始测评 · 最近项目' },
  agents: { title: '智能体', subtitle: '角色 · 技能 · MCP' },
  chat: { title: 'AI 助手', subtitle: '专家模式 · 项目上下文' },
  projects: { title: '测评项目', subtitle: '场景入口与项目进度' },
  project: { title: '项目工作台', subtitle: '范围 · 证据 · 记录 · 报告' },
  assets: { title: '资产核查', subtitle: '服务器资产与远程只读核查' },
  standards: { title: '标准库', subtitle: '标准与指标' },
  evidence: { title: '材料库', subtitle: '项目材料' },
  assess: { title: '测评记录', subtitle: '指标测评明细' },
  reports: { title: '测评报告', subtitle: '整体报告与模板' },
  skills: { title: '技能', subtitle: '技能包' },
  mcp: { title: 'MCP 服务', subtitle: '外部工具' },
  settings: { title: '系统设置', subtitle: '模型 · 脱敏 · 审计' },
  users: { title: '用户管理', subtitle: '账号 · 角色 · 权限' },
  bench: { title: '模型评测', subtitle: 'GM-Bench · 国密能力基准' },
};
App.isAdmin = function () { return !!(App.state.auth && App.state.auth.role === 'admin'); };
App.hasPerm = function (key) {
  if (App.isAdmin()) return true;
  if (!key) return true;
  if (key === '_admin') return false;
  const perms = (App.state.auth && Array.isArray(App.state.auth.permissions)) ? App.state.auth.permissions : [];
  return perms.includes(key);
};
App.hasAnyPerm = function (keys) { return (keys || []).some(k => App.hasPerm(k)); };
const ROUTE_PERMS = {
  chat: ['chat'],
  projects: ['projects'],
  project: ['projects'],
  assets: ['assets'],
  standards: ['standards', 'standards_manage'],
  evidence: ['evidence'],
  assess: ['assess'],
  reports: ['reports', 'templates_manage'],
  agents: ['agents', 'agents_manage'],
  skills: ['skills', 'skills_manage'],
  mcp: ['mcp'],
  settings: ['model_config', 'sensitive', 'audit'],
  users: ['_admin'],
  bench: ['model_eval'],
};
App.applyPermissions = function () {
  document.querySelectorAll('[data-perm]').forEach(el => {
    const keys = String(el.dataset.perm || '').split(',').map(x => x.trim()).filter(Boolean);
    el.classList.toggle('perm-hidden', keys.length > 0 && !App.hasAnyPerm(keys));
  });
  document.querySelectorAll('[data-admin-only]').forEach(el => {
    el.classList.toggle('perm-hidden', !App.isAdmin());
  });
  document.querySelectorAll('a[href="#/settings"]').forEach(el => {
    el.classList.toggle('perm-hidden', !App.hasAnyPerm(['model_config', 'sensitive', 'audit']));
  });
  document.querySelectorAll('a[href="#/mcp"]').forEach(el => {
    el.classList.toggle('perm-hidden', !App.hasPerm('mcp'));
  });
  document.querySelectorAll('a[href="#/users"]').forEach(el => {
    el.classList.toggle('perm-hidden', !App.isAdmin());
  });
};
function copyTextToClipboard(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    return navigator.clipboard.writeText(text).then(() => true).catch(() => fallbackCopy(text));
  }
  return Promise.resolve(fallbackCopy(text));
}
function fallbackCopy(text) {
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  } catch (e) { return false; }
}
document.addEventListener('click', async e => {
  const btn = e.target.closest && e.target.closest('[data-copy-code]');
  if (!btn) return;
  e.preventDefault();
  e.stopPropagation();
  const box = btn.closest('.code-block, .raw-block');
  const pre = box ? box.querySelector('pre') : null;
  const ok = await copyTextToClipboard(pre ? (pre.innerText || pre.textContent || '') : '');
  if (!ok) { if (typeof toast === 'function') toast('复制失败，请手动选择文本复制', 'error'); return; }
  const old = btn.textContent;
  btn.textContent = '已复制';
  btn.classList.add('copied');
  setTimeout(() => { btn.textContent = old || '复制'; btn.classList.remove('copied'); }, 1500);
});

App.route = function () {
  if (!location.hash || location.hash === '#' || location.hash === '#/') {
    location.hash = '#/dashboard';
  }
  const raw = (location.hash || '#/dashboard').replace(/^#\/?/, '').split('?')[0] || 'dashboard';
  let route = App.meta[raw] ? raw : 'dashboard';
  const requiredPerms = ROUTE_PERMS[route];
  if (requiredPerms && !App.hasAnyPerm(requiredPerms)) {
    toast('当前账号无权限访问该页面', 'info');
    location.hash = '#/dashboard';
    return;
  }
  App.state.route = route;
  $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.route === route || (route === 'project' && a.dataset.route === 'projects')));
  const meta = App.meta[route];
  const pt = document.getElementById('page-title');
  const ps = document.getElementById('page-subtitle');
  if (pt) pt.textContent = meta.title;
  if (ps) ps.textContent = meta.subtitle;
  const sidebar = $('.sidebar');
  if (sidebar) sidebar.classList.remove('open');
  const view = document.getElementById('view');
  if (!view) return;
  view.innerHTML = '';
  const fn = App.pages[route];
  if (fn) {
    Promise.resolve(fn(view)).catch(err => {
      console.error(err);
      view.innerHTML = `<div class="card"><div class="empty"><h3>页面加载失败</h3><p>${esc(err.message || String(err))}</p></div></div>`;
      toast(err.message || String(err), 'error');
    });
  }
};

window.addEventListener('hashchange', () => App.route());
window.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });
