/* Session-bound assessment graph panel: asset topology & indicator progress */
(function () {
  const NS = 'http://www.w3.org/2000/svg';
  const NODE_SIZE = {
    project: [176, 68],
    asset: [212, 68],
    category: [176, 62],
    check: [220, 64],
    indicator: [232, 64],
  };
  const COL_X = { l0: 0, l1: 330, l2: 640 };
  const GAP_CHILD = 14;
  const GAP_GROUP = 30;
  const SEEN_STORAGE_KEY = 'zhijian.graph.seen.v1';
  const SEEN_LIMIT = 100;
  const POSITIONS_STORAGE_KEY = 'zhijian.graph.positions.v1';

  function loadAllPositions() {
    try {
      const raw = JSON.parse(localStorage.getItem(POSITIONS_STORAGE_KEY) || '{}');
      return raw && typeof raw === 'object' ? raw : {};
    } catch (e) { return {}; }
  }
  function saveAllPositions(all) {
    try { localStorage.setItem(POSITIONS_STORAGE_KEY, JSON.stringify(all)); } catch (e) { /* ignore */ }
  }

  function loadSeenReplayKeys() {
    try {
      const raw = JSON.parse(localStorage.getItem(SEEN_STORAGE_KEY) || '[]');
      return new Set(Array.isArray(raw) ? raw.map(String) : []);
    } catch (e) {
      return new Set();
    }
  }

  const seenReplayKeys = loadSeenReplayKeys();

  function markReplaySeen(key) {
    if (!key) return;
    seenReplayKeys.add(key);
    try {
      let list = Array.from(seenReplayKeys);
      if (list.length > SEEN_LIMIT) {
        const trimmed = list.slice(-SEEN_LIMIT);
        seenReplayKeys.clear();
        trimmed.forEach(k => seenReplayKeys.add(k));
        list = trimmed;
      }
      localStorage.setItem(SEEN_STORAGE_KEY, JSON.stringify(list));
    } catch (e) { /* storage may be unavailable */ }
  }
  const META_LABELS = {
    standard_hint: '标准要求', category: '分类', risk_level: '风险级别', severity: '严重级别',
    conclusion: '结论', check_id: '检查项 ID', asset_id: '资产 ID', status: '状态', progress: '进度',
    host: '主机', port: '端口', os: '操作系统', username: '登录用户', owner: '负责人',
    environment: '运行环境', asset_type: '资产类型', hostname: '主机名', evidence_doc_id: '证据材料',
    run_id: '运行 ID', last_run_id: '最近运行 ID', last_checked_at: '最近测评', description: '描述',
    count: '数量', total: '总数', passed: '通过', warnings: '警告', failed: '失败', errors: '异常',
    checks: '检查项', indicators: '指标', clause: '条款', score: '得分', percent: '百分比',
    completed: '已完成', label: '标签', requirement: '要求原文', analysis: '分析内容', level: '级别',
    record_id: '记录 ID', asset_count: '资产数量', assessed_count: '已测评数量',
    evaluated_count: '已评估数量', indicator_count: '指标数量', duration_ms: '耗时（毫秒）',
    standard_name: '绑定标准', assessment_status: '测评状态', selected: '当前选中',
  };

  function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }

  function safeType(t) {
    return String(t || 'other').replace(/[^a-z0-9_-]/gi, '') || 'other';
  }

  function typeLabel(t) {
    return ({ project: '项目', asset: '资产', check: '检查项', category: '指标分类', indicator: '指标' })[t] || (t || '节点');
  }

  function rawStatus(n) {
    return n && n.status != null ? String(n.status).trim() : '';
  }

  function statusClass(n) {
    const raw = rawStatus(n);
    if (!raw) return 'pending';
    const s = raw.toLowerCase();
    if (['pass', 'passed', 'ok', 'done', 'completed', 'success'].includes(s) || ['符合', '已评估', '已完成', '已进行'].includes(raw)) return 'ok';
    if (['warn', 'warning', 'partial'].includes(s) || ['部分符合', '部分完成'].includes(raw)) return 'warn';
    if (['fail', 'failed'].includes(s) || raw === '不符合') return 'fail';
    if (['error'].includes(s) || ['测评异常', '异常'].includes(raw)) return 'error';
    if (['running', 'in_progress', 'active'].includes(s) || ['测评中', '评估中', '进行中', '检查中', '核查中'].includes(raw)) return 'running';
    if (['pending', 'idle', 'todo', 'queued'].includes(s) || ['未评估', '未测评', '未进行', '未开始', '待执行', '待检查'].includes(raw)) return 'pending';
    if (s === 'info') return 'info';
    return 'pending';
  }

  function statusState(n) {
    const raw = rawStatus(n);
    const s = raw.toLowerCase();
    const cls = statusClass(n);
    const type = (n && n.type) || '';
    if (!raw) {
      if (type === 'check') return { cls, label: '未进行' };
      if (type === 'asset') return { cls, label: '未测评' };
      if (type === 'indicator' || type === 'category') return { cls, label: '未评估' };
      return { cls, label: '未开始' };
    }
    if (cls === 'running') {
      if (['running', 'in_progress', 'active'].includes(s)) {
        return { cls, label: type === 'asset' ? '测评中' : (type === 'indicator' || type === 'category' ? '评估中' : '进行中') };
      }
      return { cls, label: raw };
    }
    if (cls === 'pending') {
      if (['pending', 'todo', 'queued'].includes(s)) return { cls, label: type === 'check' ? '未进行' : '未开始' };
      if (s === 'idle') return { cls, label: type === 'asset' ? '未测评' : (type === 'indicator' || type === 'category' ? '未评估' : '未开始') };
      return { cls, label: raw };
    }
    if (cls === 'ok') {
      if (['pass', 'passed', 'ok'].includes(s)) return { cls, label: type === 'check' ? '通过' : '符合' };
      if (['done', 'completed', 'success'].includes(s) || ['已完成', '已评估', '已进行'].includes(raw)) {
        if (type === 'indicator' || type === 'category') return { cls, label: '已评估' };
        if (['done', 'completed', 'success'].includes(s) || raw === '已完成') return { cls, label: '已完成' };
        return { cls, label: raw };
      }
      return { cls, label: raw };
    }
    if (cls === 'warn') {
      if (s === 'partial') return { cls, label: '部分完成' };
      if (s === 'warn' || s === 'warning') return { cls, label: '警告' };
      return { cls, label: raw };
    }
    if (cls === 'fail') {
      if (s === 'fail' || s === 'failed') return { cls, label: '不符合' };
      return { cls, label: raw };
    }
    if (cls === 'error') {
      if (s === 'error') return { cls, label: type === 'asset' ? '测评异常' : '异常' };
      return { cls, label: raw };
    }
    if (cls === 'info') return { cls, label: type === 'check' ? '已完成' : raw };
    return { cls, label: raw };
  }

  function isTerminalStatus(n) {
    const sc = statusClass(n);
    return sc === 'ok' || sc === 'warn' || sc === 'fail' || sc === 'error' || sc === 'info';
  }

  function fitTextEl(el, str, maxPx) {
    str = String(str == null ? '' : str).replace(/\s+/g, ' ').trim();
    el.textContent = str;
    if (!str || typeof el.getComputedTextLength !== 'function') return;
    if (el.getComputedTextLength() <= maxPx) return;
    const chars = Array.from(str);
    let lo = 0;
    let hi = chars.length - 1;
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      el.textContent = chars.slice(0, mid).join('') + '…';
      if (el.getComputedTextLength() <= maxPx) lo = mid;
      else hi = mid - 1;
    }
    el.textContent = chars.slice(0, lo).join('') + '…';
  }

  function metaVal(v) {
    if (v == null || v === '') return '';
    if (Array.isArray(v)) return v.map(x => (x && typeof x === 'object') ? JSON.stringify(x) : String(x)).join('、');
    if (typeof v === 'object') return JSON.stringify(v);
    return String(v);
  }

  function sizeOf(n) {
    const [w, h] = NODE_SIZE[n.type] || [204, 64];
    return { w, h };
  }

  function collectAncestors(activeId, edges) {
    const set = new Set();
    if (!activeId) return set;
    const rev = new Map();
    for (const e of edges || []) {
      if (!rev.has(e.target)) rev.set(e.target, []);
      rev.get(e.target).push(e.source);
    }
    const q = [activeId];
    while (q.length) {
      const id = q.shift();
      if (set.has(id)) continue;
      set.add(id);
      for (const s of rev.get(id) || []) if (!set.has(s)) q.push(s);
    }
    return set;
  }

  function computeIndicatorLayout(nodes, edges) {
    const positions = new Map();
    const nodeMap = new Map(nodes.map(n => [n.id, n]));
    const projects = nodes.filter(n => n.type === 'project');
    const categories = nodes.filter(n => n.type === 'category');
    const others = nodes.filter(n => n.type !== 'project' && n.type !== 'category');

    const catIds = new Set(categories.map(n => n.id));
    const parentOf = new Map();
    for (const e of edges || []) {
      if (!catIds.has(e.source)) continue;
      const target = nodeMap.get(e.target);
      const targetIsOther = target && target.type !== 'project' && target.type !== 'category';
      if (targetIsOther && !parentOf.has(target.id)) parentOf.set(target.id, e.source);
    }
    const childBlocks = new Map();
    const orphans = [];
    for (const n of others) {
      const p = parentOf.get(n.id);
      if (p) {
        if (!childBlocks.has(p)) childBlocks.set(p, []);
        childBlocks.get(p).push(n);
      } else {
        orphans.push(n);
      }
    }
    const blocks = categories.map(cat => ({ head: cat, kids: childBlocks.get(cat.id) || [] }));
    if (orphans.length) blocks.push({ head: null, kids: orphans });

    if (!blocks.length) {
      projects.forEach((p, i) => {
        const { w, h } = sizeOf(p);
        positions.set(p.id, { n: p, w, h, cx: (i - (projects.length - 1) / 2) * (w + 28), cy: 0 });
      });
      return boundsOf(positions);
    }

    const COL_WIDTH = 232;
    const COL_GAP = 56;
    const BLOCK_GAP = 34;
    const HEAD_KID_GAP = 26;
    const measure = b => {
      const kidsH = b.kids.reduce((sum, k) => sum + sizeOf(k).h, 0) + Math.max(0, b.kids.length - 1) * GAP_CHILD;
      if (!b.head) return kidsH;
      const headH = sizeOf(b.head).h;
      return headH + (b.kids.length ? HEAD_KID_GAP + kidsH : 0);
    };

    const nCols = Math.min(4, Math.max(1, blocks.length));
    const cols = Array.from({ length: nCols }, () => ({ blocks: [], h: 0 }));
    for (const b of blocks) {
      b._h = measure(b);
      let idx = 0;
      for (let i = 1; i < cols.length; i++) {
        if (cols[i].h < cols[idx].h - 0.5) idx = i;
      }
      cols[idx].blocks.push(b);
      cols[idx].h += b._h + BLOCK_GAP;
    }

    cols.forEach((col, ci) => {
      const cx = ci * (COL_WIDTH + COL_GAP) + COL_WIDTH / 2;
      let y = 0;
      for (const b of col.blocks) {
        if (b.head) {
          const { w, h } = sizeOf(b.head);
          positions.set(b.head.id, { n: b.head, w, h, cx, cy: y + h / 2 });
          y += h;
        }
        if (b.kids.length) {
          if (b.head) y += HEAD_KID_GAP;
          for (const k of b.kids) {
            const { w, h } = sizeOf(k);
            positions.set(k.id, { n: k, w, h, cx, cy: y + h / 2 });
            y += h + GAP_CHILD;
          }
          y -= GAP_CHILD;
        }
        y += BLOCK_GAP;
      }
    });

    const gridMaxX = nCols * COL_WIDTH + (nCols - 1) * COL_GAP;
    if (projects.length) {
      const topGap = 46;
      const centerX = gridMaxX / 2;
      projects.forEach((p, i) => {
        const { w, h } = sizeOf(p);
        const offset = (i - (projects.length - 1) / 2) * (w + 28);
        positions.set(p.id, { n: p, w, h, cx: centerX + offset, cy: -topGap - h / 2 });
      });
    }
    return boundsOf(positions);
  }

  function boundsOf(positions) {
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const p of positions.values()) {
      minX = Math.min(minX, p.cx - p.w / 2);
      maxX = Math.max(maxX, p.cx + p.w / 2);
      minY = Math.min(minY, p.cy - p.h / 2);
      maxY = Math.max(maxY, p.cy + p.h / 2);
    }
    if (!isFinite(minX)) { minX = -120; maxX = 120; minY = -60; maxY = 60; }
    return { positions, bounds: { minX, maxX, minY, maxY } };
  }

  function computeLayout(nodes, edges, mode) {
    if (mode === 'indicator') return computeIndicatorLayout(nodes, edges);
    const positions = new Map();
    const isL0 = n => n.type === 'project';
    const isL1 = n => (mode === 'indicator' ? n.type === 'category' : n.type === 'asset');
    const isL2 = n => !isL0(n) && !isL1(n);
    const layer0 = nodes.filter(isL0);
    const layer1 = nodes.filter(isL1);
    const layer2 = nodes.filter(isL2);
    const l2X = layer1.length ? COL_X.l2 : COL_X.l1;

    const l1Ids = new Set(layer1.map(n => n.id));
    const nodeMap = new Map(nodes.map(n => [n.id, n]));
    const parentOf = new Map();
    for (const e of edges || []) {
      if (!l1Ids.has(e.source)) continue;
      const target = nodeMap.get(e.target);
      if (target && isL2(target) && !parentOf.has(target.id)) parentOf.set(target.id, e.source);
    }
    const childBlocks = new Map();
    const orphans = [];
    for (const n of layer2) {
      const p = parentOf.get(n.id);
      if (p) {
        if (!childBlocks.has(p)) childBlocks.set(p, []);
        childBlocks.get(p).push(n);
      } else {
        orphans.push(n);
      }
    }

    let cursorY = 0;
    const placeStack = (list, x) => {
      const startY = cursorY;
      for (const n of list) {
        const { w, h } = sizeOf(n);
        positions.set(n.id, { n, w, h, cx: x, cy: cursorY + h / 2 });
        cursorY += h + GAP_CHILD;
      }
      return { startY, endY: cursorY - GAP_CHILD };
    };

    for (const p of layer1) {
      const { w, h } = sizeOf(p);
      const kids = childBlocks.get(p.id) || [];
      if (kids.length) {
        const y0 = cursorY;
        const block = placeStack(kids, l2X);
        const mid = (y0 + block.endY) / 2;
        positions.set(p.id, { n: p, w, h, cx: COL_X.l1, cy: mid });
        cursorY += GAP_GROUP;
      } else {
        positions.set(p.id, { n: p, w, h, cx: COL_X.l1, cy: cursorY + h / 2 });
        cursorY += h + GAP_GROUP;
      }
    }
    if (orphans.length) {
      if (positions.size) cursorY += GAP_GROUP;
      placeStack(orphans, l2X);
    }

    if (layer0.length) {
      const ys = Array.from(positions.values()).map(p => p.cy);
      const centerY = ys.length ? (Math.min.apply(null, ys) + Math.max.apply(null, ys)) / 2 : 0;
      layer0.forEach((p, i) => {
        const { w, h } = sizeOf(p);
        const offset = (i - (layer0.length - 1) / 2) * (h + 38);
        positions.set(p.id, { n: p, w, h, cx: COL_X.l0, cy: centerY + offset });
      });
    }

    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const p of positions.values()) {
      minX = Math.min(minX, p.cx - p.w / 2);
      maxX = Math.max(maxX, p.cx + p.w / 2);
      minY = Math.min(minY, p.cy - p.h / 2);
      maxY = Math.max(maxY, p.cy + p.h / 2);
    }
    if (!isFinite(minX)) { minX = -120; maxX = 120; minY = -60; maxY = 60; }
    return { positions, bounds: { minX, maxX, minY, maxY } };
  }

  function edgePath(a, b, mode) {
    if (mode === 'indicator' && b.cy > a.cy) {
      const sx = a.cx, sy = a.cy + a.h / 2;
      const ex = b.cx, ey = b.cy - b.h / 2;
      if (ey > sy) {
        const dy = Math.max(16, (ey - sy) * 0.55);
        return `M${sx.toFixed(1)},${sy.toFixed(1)} C${sx.toFixed(1)},${(sy + dy).toFixed(1)} ${ex.toFixed(1)},${(ey - dy).toFixed(1)} ${ex.toFixed(1)},${ey.toFixed(1)}`;
      }
    }
    let sx, ex, dir;
    if (b.cx >= a.cx) { sx = a.cx + a.w / 2; ex = b.cx - b.w / 2; dir = 1; }
    else { sx = a.cx - a.w / 2; ex = b.cx + b.w / 2; dir = -1; }
    const sy = a.cy, ey = b.cy;
    const dx = Math.max(42, Math.abs(ex - sx) * 0.48);
    return `M${sx.toFixed(1)},${sy.toFixed(1)} C${(sx + dx * dir).toFixed(1)},${sy.toFixed(1)} ${(ex - dx * dir).toFixed(1)},${ey.toFixed(1)} ${ex.toFixed(1)},${ey.toFixed(1)}`;
  }

  function nodeStatusBadge(node) {
    const st = statusState(node);
    const map = {
      ok: 'badge-green', warn: 'badge-yellow', fail: 'badge-red',
      error: 'badge-purple', running: 'badge-blue', info: 'badge-blue', pending: 'badge-gray',
    };
    const spin = st.cls === 'running' ? '<span class="mini-spin"></span>' : '';
    return `<span class="badge ${map[st.cls] || 'badge-gray'}">${spin}${esc(st.label)}</span>`;
  }

  function progressInfo(p, running) {
    p = p || {};
    let pct = Number(p.percent);
    if (p.percent == null || !isFinite(pct)) {
      const ta = Number(p.total_assets || 0), ca = Number(p.completed_assets || 0);
      const tc = Number(p.total_checks || 0), cc = Number(p.completed_checks || 0);
      if (ta > 0) pct = (ca / ta) * 100;
      else if (tc > 0) pct = (cc / tc) * 100;
      else if (Number(p.total || 0) > 0) pct = (Number(p.done != null ? p.done : (p.completed || 0)) / Number(p.total)) * 100;
      else pct = running ? 0 : 100;
    }
    pct = clamp(Math.round(pct), 0, 100);
    const totalAssets = p.total_assets != null ? Number(p.total_assets) : (p.total != null ? Number(p.total) : null);
    const doneAssets = p.completed_assets != null ? Number(p.completed_assets) : (p.completed != null ? Number(p.completed) : (p.done != null ? Number(p.done) : null));
    const totalChecks = p.total_checks != null ? Number(p.total_checks) : null;
    const doneChecks = p.completed_checks != null ? Number(p.completed_checks) : null;
    const currentAsset = p.current_asset_name || p.current_asset || '';
    const currentCheck = p.current_check_title || p.current_check || '';
    const label = p.label || 'AI 测评进行中';
    return {
      pct, totalAssets, doneAssets, totalChecks, doneChecks, currentAsset, currentCheck, label,
      startedAt: p.started_at || '', preview: !!p.preview, unitLabel: p.unit_label || '检查项',
    };
  }

  function collectRefs(root) {
    return {
      workspace: root.querySelector('[data-graph="workspace"]'),
      stage: root.querySelector('[data-graph="stage"]'),
      svg: root.querySelector('[data-graph="svg"]'),
      viewport: root.querySelector('[data-graph="viewport"]'),
      edgeLayer: root.querySelector('[data-graph="edges"]'),
      nodeLayer: root.querySelector('[data-graph="nodes"]'),
      modeTabs: root.querySelector('[data-graph="mode-tabs"]'),
      refreshBtn: root.querySelector('[data-graph="refresh"]'),
      tidyBtn: root.querySelector('[data-graph="tidy"]'),
      progress: root.querySelector('[data-graph="progress"]'),
      overlay: root.querySelector('[data-graph="overlay"]'),
      detail: root.querySelector('[data-graph="detail"]'),
      legend: root.querySelector('[data-graph="legend"]'),
      zoom: root.querySelector('.graph-zoom'),
      steps: root.querySelector('[data-graph="steps"]'),
      state: root.querySelector('[data-graph="state"]'),
    };
  }

  function GraphPanel(container, opts) {
    this.container = container || null;
    this.opts = opts || {};
    this.sessionId = '';
    this.mode = 'asset';
    this.hasProject = true;
    this.data = null;
    this.layout = null;
    this.refs = null;
    this.nodeEls = new Map();
    this.edgeEls = [];
    this.renderedTopo = '';
    this.seenNodes = new Set();
    this.view = { x: 0, y: 0, k: 1 };
    this.userPannedAt = 0;
    this.lastCenteredActive = '';
    this.lastActiveNode = '';
    this.lastStepActive = '';
    this.stepsSig = '';
    this.replay = null;
    this.autoTimer = null;
    this.sawLiveRunning = false;
    this.lastRawData = null;
    this.lastAutoCenter = 0;
    this.hasAutoCentered = false;
    this.selectedNodeId = '';
    this.detailSig = '';
    this.detailNodeId = '';
    this.running = false;
    this.lastRunning = false;
    this.hasRenderedOnce = false;
    this.pollTimer = null;
    this.pollToken = 0;
    this.loadSeq = 0;
    this.loadError = '';
    this.lastErrToastAt = 0;
    this.glideTimer = null;
    this.mounted = false;
    this.destroyed = false;
    this.suppressClick = false;
    this.nodeDrag = null;
    this.resizeHandler = null;
  }

  GraphPanel.prototype.alive = function () {
    return !this.destroyed && !!this.container && this.container.isConnected;
  };

  GraphPanel.prototype.mount = function (container) {
    if (container) this.container = container;
    if (!this.container) return this;
    this.destroyed = false;
    const expandBtn = this.opts && typeof this.opts.onExpand === 'function' ? '<button type="button" data-zoom="expand" title="放大查看" aria-label="放大查看">⤢</button>' : '';
    this.container.innerHTML = `<div class="graph-panel-inner graph-page graph-embed">
      <div class="graph-workspace" data-graph="workspace">
        <div class="graph-stage" data-graph="stage">
          <svg class="graph-svg" data-graph="svg" aria-label="会话合规视图">
            <g class="graph-viewport" data-graph="viewport">
              <g class="graph-edge-layer" data-graph="edges"></g>
              <g class="graph-node-layer" data-graph="nodes"></g>
            </g>
          </svg>
          <div class="graph-toolbar">
            <div class="graph-toolbar-group">
              <div class="graph-mode-tabs" data-graph="mode-tabs" role="tablist">
                <button class="graph-mode-tab" data-mode="asset" type="button">资产测评拓扑</button>
                <button class="graph-mode-tab" data-mode="indicator" type="button">指标进度</button>
              </div>
            </div>
            <div class="graph-toolbar-group">
              <span class="graph-state-badge s-pending" data-graph="state"></span>
              <button class="btn btn-sm" data-graph="tidy" type="button" title="清除手动拖动位置并自动整理布局">一键整理</button>
              <button class="btn btn-sm" data-graph="refresh" type="button">刷新</button>
            </div>
          </div>
          <div class="graph-progress-pill hidden" data-graph="progress"></div>
          <div class="graph-overlay hidden" data-graph="overlay"></div>
          <div class="graph-legend" data-graph="legend"></div>
          <div class="graph-zoom">
            <button type="button" data-zoom="in" title="放大">+</button>
            <button type="button" data-zoom="out" title="缩小">−</button>
            <button type="button" data-zoom="fit" class="fit" title="适应画布">适应</button>
            <button type="button" data-zoom="reset" class="fit" title="一键整理并恢复自动布局">整理</button>
            ${expandBtn}
          </div>
          <div class="graph-steps hidden" data-graph="steps"></div>
          <div class="graph-stage-hint">拖拽空白平移 · 拖动节点调整位置 · 滚轮缩放 · 双击聚焦 · 点击节点查看详情</div>
        </div>
        <aside class="graph-detail" data-graph="detail" aria-live="polite"></aside>
      </div>
    </div>`;
    this.refs = collectRefs(this.container);
    this.mounted = true;
    this.bindDom();
    this.renderLegend();
    this.syncToolbar();
    this.resizeHandler = () => {
      if (!this.alive() || !this.refs || !this.layout) return;
      if (!this.userPannedAt || Date.now() - this.userPannedAt > 10000) this.fitView(false);
      else this.applyTransform();
    };
    window.addEventListener('resize', this.resizeHandler);
    if (!this.sessionId) {
      this.setOverlay('center', `<div class="graph-overlay-card">
        <h3>合规视图</h3>
        <p>当前会话绑定项目或标准后，可在此查看资产测评拓扑与指标进度。</p>
      </div>`);
    } else if (this.data) {
      this.applyTransform();
    } else {
      this.showLoadingOverlay();
      this.loadGraph();
    }
    return this;
  };

  GraphPanel.prototype.destroy = function () {
    this.destroyed = true;
    this.stopReplay();
    this.stopTimers();
    if (this.glideTimer) { clearTimeout(this.glideTimer); this.glideTimer = null; }
    if (this.resizeHandler) {
      window.removeEventListener('resize', this.resizeHandler);
      this.resizeHandler = null;
    }
    this.sessionId = '';
    this.data = null;
    this.layout = null;
    this.nodeEls = new Map();
    this.edgeEls = [];
    this.refs = null;
    this.mounted = false;
    if (this.container) this.container.innerHTML = '';
    this.container = null;
  };

  GraphPanel.prototype.resetQueryState = function () {
    this.stopTimers();
    if (this.glideTimer) { clearTimeout(this.glideTimer); this.glideTimer = null; }
    this.data = null;
    this.layout = null;
    this.renderedTopo = '';
    this.nodeEls = new Map();
    this.edgeEls = [];
    this.seenNodes = new Set();
    this.view = { x: 0, y: 0, k: 1 };
    this.userPannedAt = 0;
    this.lastCenteredActive = '';
    this.lastActiveNode = '';
    this.lastStepActive = '';
    this.stepsSig = '';
    this.replay = null;
    this.clearAutoReplay();
    this.sawLiveRunning = false;
    this.lastRawData = null;
    this.lastAutoCenter = 0;
    this.hasAutoCentered = false;
    this.selectedNodeId = '';
    this.detailSig = '';
    this.detailNodeId = '';
    this.running = false;
    this.lastRunning = false;
    this.hasRenderedOnce = false;
    this.loadError = '';
    this.lastErrToastAt = 0;
  };

  GraphPanel.prototype.setSession = function (sessionId, opts) {
    opts = opts || {};
    const nextId = sessionId ? String(sessionId) : '';
    const changed = nextId !== String(this.sessionId || '');
    const nextHasProject = opts.hasProject === undefined ? this.hasProject : !!opts.hasProject;
    const bindingChanged = nextHasProject !== this.hasProject;
    this.hasProject = nextHasProject;
    if (!nextId) {
      this.sessionId = '';
      this.resetQueryState();
      if (this.refs) {
        this.clearSvg();
        this.hideProgressPill();
        this.syncToolbar();
        this.setOverlay('center', `<div class="graph-overlay-card">
          <h3>合规视图</h3>
          <p>当前会话未绑定项目或标准，请先在会话设置中选择项目或绑定标准后再查看合规视图。</p>
        </div>`);
      }
      return;
    }
    this.sessionId = nextId;
    const needReset = changed || !!opts.reset || bindingChanged;
    const requestedMode = opts.mode === 'indicator' ? 'indicator' : (opts.mode === 'asset' ? 'asset' : '');
    if (!this.hasProject) {
      this.mode = 'indicator';
    } else if (requestedMode && (changed || bindingChanged || opts.reset)) {
      this.mode = requestedMode;
    } else if (changed) {
      this.mode = 'asset';
    }
    if (needReset) {
      this.resetQueryState();
      if (this.refs) {
        this.clearSvg();
        this.hideProgressPill();
        this.syncToolbar();
        this.showLoadingOverlay();
      }
    }
    if (changed || opts.force || needReset || !this.data) {
      this.stopTimers();
      this.loadGraph();
    }
  };

  GraphPanel.prototype.refresh = function () {
    if (!this.sessionId || !this.alive()) return;
    if (!this.data) this.showLoadingOverlay();
    this.loadGraph();
  };

  GraphPanel.prototype.fit = function () {
    if (!this.alive() || !this.layout) return;
    this.userPannedAt = 0;
    this.lastCenteredActive = '';
    this.fitView(true);
  };

  GraphPanel.prototype.applyTransform = function () {
    if (!this.refs || !this.refs.viewport) return;
    const v = this.view;
    this.refs.viewport.style.transform = `translate(${v.x.toFixed(2)}px, ${v.y.toFixed(2)}px) scale(${v.k.toFixed(4)})`;
    if (this.refs.stage) {
      const dot = Math.max(10, 24 * v.k);
      this.refs.stage.style.backgroundSize = `${dot.toFixed(1)}px ${dot.toFixed(1)}px`;
      this.refs.stage.style.backgroundPosition = `${v.x.toFixed(1)}px ${v.y.toFixed(1)}px`;
    }
  };

  GraphPanel.prototype.setView = function (next, animate) {
    this.view = { x: next.x, y: next.y, k: next.k };
    const vp = this.refs && this.refs.viewport;
    if (vp) {
      if (animate) {
        vp.classList.add('gliding');
        if (this.glideTimer) clearTimeout(this.glideTimer);
        this.glideTimer = setTimeout(() => {
          this.glideTimer = null;
          if (vp.isConnected) vp.classList.remove('gliding');
        }, 330);
      } else {
        vp.classList.remove('gliding');
      }
    }
    this.applyTransform();
  };

  GraphPanel.prototype.fitView = function (animate) {
    const refs = this.refs;
    if (!refs || !refs.stage || !this.layout) return;
    const vw = refs.stage.clientWidth || 800;
    const vh = refs.stage.clientHeight || 600;
    const b = this.layout.bounds;
    const stepsH = refs.steps && !refs.steps.classList.contains('hidden') ? refs.steps.offsetHeight : 0;
    const pad = vw < 760
      ? { l: 24, r: 24, t: 152, b: Math.max(84, 80 + stepsH) }
      : { l: 72, r: 72, t: 118, b: Math.max(60, 72 + stepsH) };
    const availW = Math.max(120, vw - pad.l - pad.r);
    const availH = Math.max(120, vh - pad.t - pad.b);
    const bw = Math.max(1, b.maxX - b.minX);
    const bh = Math.max(1, b.maxY - b.minY);
    let k = Math.min(availW / bw, availH / bh);
    const minK = vw < 760 ? 0.34 : 0.2;
    k = clamp(k, minK, 1.2);
    const x = pad.l + (availW - bw * k) / 2 - b.minX * k;
    const y = pad.t + (availH - bh * k) / 2 - b.minY * k;
    this.setView({ x, y, k }, animate);
  };

  GraphPanel.prototype.centerOnNode = function (pos, animate) {
    const refs = this.refs;
    if (!refs || !refs.stage || !pos) return;
    const vw = refs.stage.clientWidth || 800;
    const vh = refs.stage.clientHeight || 600;
    const k = this.view.k;
    const x = vw / 2 - pos.cx * k;
    const y = vh / 2 + 12 - pos.cy * k;
    this.setView({ x, y, k }, animate);
  };

  GraphPanel.prototype.zoomAt = function (factor, cx, cy) {
    const k0 = this.view.k;
    const k = clamp(k0 * factor, 0.12, 3.2);
    if (Math.abs(k - k0) < 0.0001) return;
    const x = cx - (cx - this.view.x) * (k / k0);
    const y = cy - (cy - this.view.y) * (k / k0);
    this.userPannedAt = Date.now();
    this.setView({ x, y, k }, false);
  };

  GraphPanel.prototype.clearSvg = function () {
    const refs = this.refs;
    if (!refs) return;
    if (refs.nodeLayer) refs.nodeLayer.innerHTML = '';
    if (refs.edgeLayer) refs.edgeLayer.innerHTML = '';
    this.nodeEls.clear();
    this.edgeEls = [];
  };

  GraphPanel.prototype.buildCtx = function () {
    const d = this.data || {};
    const nodes = d.nodes || [];
    const edges = d.edges || [];
    const activeId = d.active_node_id || '';
    const nodeMap = new Map(nodes.map(n => [n.id, n]));
    const ancestors = collectAncestors(activeId, edges);
    return { activeId, ancestors, nodeMap, selectedId: this.selectedNodeId };
  };

  GraphPanel.prototype.edgeClass = function (edge, ctx) {
    const parts = ['graph-edge'];
    if (edge.kind) parts.push('kind-' + safeType(edge.kind));
    if (ctx.activeId && ctx.ancestors.has(edge.source) && ctx.ancestors.has(edge.target)) {
      parts.push('active');
    } else {
      const tn = ctx.nodeMap.get(edge.target);
      if (tn) {
        const sc = statusClass(tn);
        if (isTerminalStatus(tn)) parts.push('visited', 's-' + sc);
        else if (sc === 'running') parts.push('s-running');
      }
    }
    return parts.join(' ');
  };

  GraphPanel.prototype.applyNodeData = function (g, item, ctx, isNew) {
    const n = item.n;
    const st = statusState(n);
    const prevState = g.getAttribute('data-state') || '';
    const cls = ['gnode', 'type-' + safeType(n.type), 's-' + st.cls];
    if (ctx.activeId && n.id === ctx.activeId) cls.push('active');
    if (ctx.selectedId && n.id === ctx.selectedId) cls.push('selected');
    if (isNew) cls.push('enter');
    g.setAttribute('class', cls.join(' '));
    g.setAttribute('data-state', st.cls);
    if (!isNew && prevState && prevState !== st.cls) {
      g.classList.add('state-enter');
      if (g._stateTimer) clearTimeout(g._stateTimer);
      g._stateTimer = setTimeout(() => {
        g._stateTimer = null;
        if (g.isConnected) g.classList.remove('state-enter');
      }, 650);
    }
    g.setAttribute('transform', `translate(${(item.cx - item.w / 2).toFixed(1)}, ${(item.cy - item.h / 2).toFixed(1)})`);
    const stateEl = g.querySelector('.gnode-state');
    let stateW = 0;
    if (stateEl) {
      fitTextEl(stateEl, st.label, 66);
      try { stateW = stateEl.getComputedTextLength(); } catch (e) { stateW = 0; }
    }
    const label = g.querySelector('.gnode-label');
    if (label) fitTextEl(label, n.label || n.id || '', Math.max(40, item.w - 54 - stateW));
    const sub = g.querySelector('.gnode-sub');
    if (sub) fitTextEl(sub, n.subtitle || '', item.w - 44);
    const hasProgress = n.progress != null && n.progress !== '' && isFinite(Number(n.progress));
    const pct = hasProgress ? clamp(Math.round(Number(n.progress)), 0, 100) : 0;
    const bg = g.querySelector('.gnode-progress-bg');
    const fill = g.querySelector('.gnode-progress-fill');
    if (bg) bg.style.display = hasProgress ? '' : 'none';
    if (fill) {
      fill.style.display = hasProgress ? '' : 'none';
      fill.setAttribute('width', Math.max(0, (item.w - 28) * pct / 100).toFixed(1));
    }
    const title = g.querySelector('title');
    if (title) title.textContent = [n.label || n.id, st.label, n.subtitle, hasProgress ? `进度 ${pct}%` : ''].filter(Boolean).join(' · ');
  };

  GraphPanel.prototype.currentPosKey = function () {
    return String(this.sessionId || '') + '|' + String(this.mode || 'asset');
  };

  GraphPanel.prototype.loadManualPositions = function () {
    const all = loadAllPositions();
    return all[this.currentPosKey()] || {};
  };

  GraphPanel.prototype.saveManualPositions = function (map) {
    const all = loadAllPositions();
    if (map && Object.keys(map).length) all[this.currentPosKey()] = map;
    else delete all[this.currentPosKey()];
    saveAllPositions(all);
  };

  GraphPanel.prototype.applyManualPositions = function (layout) {
    if (!layout || !layout.positions) return;
    const saved = this.loadManualPositions();
    for (const [id, pos] of layout.positions) {
      const p = saved[id];
      if (p && isFinite(Number(p.x)) && isFinite(Number(p.y))) {
        pos.cx = Number(p.x);
        pos.cy = Number(p.y);
      }
    }
    this.recomputeLayoutBounds(layout);
  };

  GraphPanel.prototype.recomputeLayoutBounds = function (layout) {
    layout = layout || this.layout;
    if (!layout || !layout.positions) return;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const p of layout.positions.values()) {
      minX = Math.min(minX, p.cx - p.w / 2);
      maxX = Math.max(maxX, p.cx + p.w / 2);
      minY = Math.min(minY, p.cy - p.h / 2);
      maxY = Math.max(maxY, p.cy + p.h / 2);
    }
    if (!isFinite(minX)) { minX = -120; maxX = 120; minY = -60; maxY = 60; }
    layout.bounds = { minX, maxX, minY, maxY };
  };

  GraphPanel.prototype.redrawEdgesFor = function (nodeId) {
    if (!this.layout) return;
    for (const rec of this.edgeEls) {
      if (rec.edge.source !== nodeId && rec.edge.target !== nodeId) continue;
      const a = this.layout.positions.get(rec.edge.source);
      const b = this.layout.positions.get(rec.edge.target);
      if (a && b) rec.el.setAttribute('d', edgePath(a, b, this.mode));
    }
  };

  GraphPanel.prototype.tidyLayout = function (silent) {
    if (!this.alive()) return;
    this.saveManualPositions({});
    this.userPannedAt = 0;
    this.lastCenteredActive = '';
    const raw = this.lastRawData || this.data;
    if (raw) this.renderGraphData(raw);
    this.fit();
    if (!silent && typeof toast === 'function') toast('已一键整理视图布局', 'success', 1600);
  };

  GraphPanel.prototype.resetManualPositions = function () {
    this.tidyLayout(true);
  };

  GraphPanel.prototype.createNodeEl = function (item, ctx, isNew) {
    const self = this;
    const n = item.n;
    const w = item.w, h = item.h;
    const g = document.createElementNS(NS, 'g');
    g.setAttribute('data-node-id', String(n.id));
    const rx = n.type === 'category' ? 18 : (n.type === 'project' ? 16 : 13);
    g.innerHTML = `<rect class="gnode-ring" x="-7" y="-7" width="${w + 14}" height="${h + 14}" rx="${rx + 6}"/>`
      + `<rect class="gnode-box" x="0" y="0" width="${w}" height="${h}" rx="${rx}"/>`
      + `<rect class="gnode-accent" x="0" y="12" width="4" height="${h - 24}" rx="2"/>`
      + `<circle class="gnode-dot" cx="18" cy="22" r="5"/>`
      + `<text class="gnode-label" x="30" y="24"></text>`
      + `<text class="gnode-state" x="${w - 14}" y="24" text-anchor="end"></text>`
      + `<text class="gnode-sub" x="30" y="42"></text>`
      + `<rect class="gnode-progress-bg" x="14" y="${h - 11}" width="${w - 28}" height="4" rx="2"/>`
      + `<rect class="gnode-progress-fill" x="14" y="${h - 11}" width="0" height="4" rx="2"/>`
      + `<title></title>`;
    g.addEventListener('click', ev => {
      ev.stopPropagation();
      if (self.suppressClick) return;
      self.onNodeClick(n.id);
    });
    g.addEventListener('dblclick', ev => {
      ev.stopPropagation();
      self.focusNode(n.id);
    });
    g.addEventListener('pointerdown', ev => {
      if (ev.button != null && ev.button !== 0) return;
      ev.stopPropagation();
      if (!self.layout) return;
      const pos = self.layout.positions.get(n.id);
      if (!pos) return;
      const drag = { id: ev.pointerId, clientX: ev.clientX, clientY: ev.clientY, cx: pos.cx, cy: pos.cy, moved: false, target: g, nodeId: n.id };
      self.nodeDrag = drag;
      try { g.setPointerCapture(ev.pointerId); } catch (err) { /* ignore */ }
      g.classList.add('dragging');
      if (self.refs && self.refs.viewport) self.refs.viewport.classList.remove('gliding');
    });
    g.addEventListener('pointermove', ev => {
      const d = self.nodeDrag;
      if (!d || d.id !== ev.pointerId || d.target !== g) return;
      const dx = ev.clientX - d.clientX;
      const dy = ev.clientY - d.clientY;
      if (!d.moved && Math.abs(dx) + Math.abs(dy) > 4) {
        d.moved = true;
        self.suppressClick = true;
      }
      if (!d.moved) return;
      ev.preventDefault();
      const pos = self.layout && self.layout.positions.get(n.id);
      if (!pos) return;
      const k = self.view.k || 1;
      pos.cx = d.cx + dx / k;
      pos.cy = d.cy + dy / k;
      g.setAttribute('transform', `translate(${(pos.cx - pos.w / 2).toFixed(1)}, ${(pos.cy - pos.h / 2).toFixed(1)})`);
      self.redrawEdgesFor(n.id);
    });
    const endNodeDrag = ev => {
      const d = self.nodeDrag;
      if (!d || d.target !== g) return;
      if (ev && ev.pointerId != null && ev.pointerId !== d.id) return;
      self.nodeDrag = null;
      g.classList.remove('dragging');
      try { g.releasePointerCapture(d.id); } catch (err) { /* ignore */ }
      if (d.moved) {
        const pos = self.layout && self.layout.positions.get(n.id);
        if (pos) {
          const map = self.loadManualPositions();
          map[n.id] = { x: Math.round(pos.cx), y: Math.round(pos.cy) };
          self.saveManualPositions(map);
          self.recomputeLayoutBounds();
          self.userPannedAt = Date.now();
        }
        setTimeout(() => { self.suppressClick = false; }, 60);
      } else {
        self.suppressClick = false;
      }
    };
    g.addEventListener('pointerup', endNodeDrag);
    g.addEventListener('pointercancel', endNodeDrag);
    g.addEventListener('lostpointercapture', ev => { if (self.nodeDrag && self.nodeDrag.target === g) endNodeDrag(ev); });
    return g;
  };

  GraphPanel.prototype.rebuildSvg = function (nodes, edges, layout, ctx) {
    const refs = this.refs;
    if (!refs || !refs.edgeLayer || !refs.nodeLayer) return;
    refs.edgeLayer.innerHTML = '';
    refs.nodeLayer.innerHTML = '';
    this.nodeEls.clear();
    this.edgeEls = [];
    for (const edge of edges) {
      const a = layout.positions.get(edge.source);
      const b = layout.positions.get(edge.target);
      if (!a || !b) continue;
      const path = document.createElementNS(NS, 'path');
      path.setAttribute('d', edgePath(a, b, this.mode));
      path.setAttribute('class', this.edgeClass(edge, ctx));
      refs.edgeLayer.appendChild(path);
      this.edgeEls.push({ el: path, edge });
    }
    for (const n of nodes) {
      const item = layout.positions.get(n.id);
      if (!item) continue;
      const isNew = !this.seenNodes.has(n.id);
      if (isNew) this.seenNodes.add(n.id);
      const g = this.createNodeEl(item, ctx, isNew);
      refs.nodeLayer.appendChild(g);
      this.applyNodeData(g, item, ctx, isNew);
      this.nodeEls.set(n.id, g);
    }
  };

  GraphPanel.prototype.updateSvg = function (nodes, edges, layout, ctx) {
    for (const n of nodes) {
      const item = layout.positions.get(n.id);
      const g = this.nodeEls.get(n.id);
      if (!item || !g) continue;
      this.applyNodeData(g, item, ctx, false);
    }
    for (const rec of this.edgeEls) {
      const a = layout.positions.get(rec.edge.source);
      const b = layout.positions.get(rec.edge.target);
      if (a && b) rec.el.setAttribute('d', edgePath(a, b, this.mode));
      rec.el.setAttribute('class', this.edgeClass(rec.edge, ctx));
    }
  };

  GraphPanel.prototype.renderNodeDetail = function (node) {
    const panel = this.refs && this.refs.detail;
    if (!panel) return;
    const metaObj = (node.meta && typeof node.meta === 'object' && !Array.isArray(node.meta)) ? node.meta : {};
    const metaRaw = (node.meta && typeof node.meta !== 'object') ? String(node.meta) : '';
    const summary = node.summary || metaObj.summary || '';
    const output = node.output != null ? String(node.output) : (metaObj.output != null ? String(metaObj.output) : '');
    const progress = node.progress != null && node.progress !== '' && isFinite(Number(node.progress))
      ? clamp(Math.round(Number(node.progress)), 0, 100) : null;
    const priority = ['conclusion', 'risk_level', 'severity', 'category', 'clause', 'level', 'requirement', 'analysis', 'standard_hint', 'description', 'host', 'port', 'os', 'username', 'environment', 'asset_type', 'asset_count', 'assessed_count', 'indicator_count', 'evaluated_count', 'progress', 'last_run_id', 'last_checked_at', 'record_id', 'duration_ms', 'standard_name', 'assessment_status'];
    const rank = k => { const i = priority.indexOf(k); return i < 0 ? priority.length : i; };
    const extra = Object.entries(metaObj)
      .filter(([k, v]) => k !== 'summary' && k !== 'output' && k !== 'selected' && metaVal(v) !== '')
      .sort((a, b) => rank(a[0]) - rank(b[0]))
      .map(([k, v]) => {
        let text = metaVal(v);
        if (/_at$/.test(k) && /\d{4}-\d{2}-\d{2}T/.test(text)) text = fmtDate(text);
        return [k, text];
      });
    const sig = JSON.stringify([node.label, node.subtitle, node.status, node.progress, summary, output, metaObj, metaRaw]);
    if (this.detailSig === sig && this.detailNodeId === node.id && panel.classList.contains('open')) return;
    this.detailSig = sig;
    this.detailNodeId = node.id;
    panel.innerHTML = `<div class="graph-detail-inner">
      <div class="graph-detail-head">
        <div style="min-width:0">
          <div class="graph-detail-kicker">${esc(typeLabel(node.type))}${node.group ? ' · ' + esc(node.group) : ''}</div>
          <h3 class="graph-detail-title">${esc(node.label || node.id || '节点详情')}</h3>
          ${node.subtitle ? `<div class="graph-detail-sub">${esc(node.subtitle)}</div>` : ''}
        </div>
        <button class="graph-detail-close" type="button" aria-label="关闭详情">×</button>
      </div>
      <div class="graph-detail-section" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;border-top:0;padding-top:0">
        ${nodeStatusBadge(node)}
        ${node.id && String(node.id) !== String(node.label || '') ? `<span class="hint mono" title="${esc(String(node.id))}">${esc(String(node.id).slice(0, 42))}</span>` : ''}
      </div>
      ${progress != null ? `<div class="graph-detail-section"><h4>完成进度 ${progress}%</h4><div class="graph-detail-progress"><i style="width:${progress}%"></i></div></div>` : ''}
      ${summary ? `<div class="graph-detail-section"><h4>摘要</h4><div class="graph-detail-text">${esc(String(summary))}</div></div>` : ''}
      ${output ? `<div class="graph-detail-section"><h4>输出详情</h4><pre class="graph-detail-pre">${esc(output)}</pre></div>` : ''}
      ${metaRaw ? `<div class="graph-detail-section"><h4>节点信息</h4><div class="graph-detail-text">${esc(metaRaw)}</div></div>` : ''}
      ${extra.length ? `<div class="graph-detail-section"><h4>节点信息</h4><dl class="graph-detail-kv">${extra.map(([k, v]) => `<dt>${esc(META_LABELS[k] || k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl></div>` : ''}
      ${node.asset_id ? `<div class="graph-detail-section"><a class="btn btn-ghost btn-sm" href="#/assets">在资产核查中查看 →</a></div>` : ''}
      ${node.type === 'indicator' && metaObj.record_id ? `<div class="graph-detail-section"><a class="btn btn-ghost btn-sm" href="#/assess">在测评记录中查看 →</a></div>` : ''}
    </div>`;
    panel.classList.add('open');
    if (this.refs && this.refs.workspace) this.refs.workspace.classList.add('has-detail');
  };

  GraphPanel.prototype.closeDetail = function () {
    this.selectedNodeId = '';
    this.detailSig = '';
    this.detailNodeId = '';
    const panel = this.refs && this.refs.detail;
    if (panel) {
      panel.classList.remove('open');
      panel.innerHTML = '';
    }
    if (this.refs && this.refs.workspace) this.refs.workspace.classList.remove('has-detail');
    this.nodeEls.forEach(g => g.classList.remove('selected'));
    if (this.refs && this.refs.steps) {
      this.refs.steps.querySelectorAll('.gs-item.selected').forEach(btn => btn.classList.remove('selected'));
    }
    this.stepsSig = '';
    requestAnimationFrame(() => { if (this.alive() && this.layout) this.fitView(false); });
  };

  GraphPanel.prototype.ensureSelectedVisible = function (nodeId) {
    if (!this.layout || !this.refs || !this.refs.stage) return;
    const pos = this.layout.positions.get(nodeId);
    if (!pos) return;
    const vw = this.refs.stage.clientWidth || 800;
    const vh = this.refs.stage.clientHeight || 600;
    const panelW = 0;
    const k = this.view.k;
    const sx = pos.cx * k + this.view.x;
    const sy = pos.cy * k + this.view.y;
    const leftLim = 40, rightLim = vw - panelW - 40, topLim = 150, botLim = vh - 96;
    let dx = 0, dy = 0;
    if (sx > rightLim) dx = rightLim - sx;
    else if (sx < leftLim) dx = leftLim - sx;
    if (sy > botLim) dy = botLim - sy;
    else if (sy < topLim) dy = topLim - sy;
    if (dx || dy) {
      this.userPannedAt = Date.now();
      this.setView({ x: this.view.x + dx, y: this.view.y + dy, k }, true);
    }
  };

  GraphPanel.prototype.updateDetailFromData = function () {
    if (!this.selectedNodeId) {
      const panel = this.refs && this.refs.detail;
      if (panel) panel.classList.remove('open');
      if (this.refs && this.refs.workspace) this.refs.workspace.classList.remove('has-detail');
      return;
    }
    const node = ((this.data && this.data.nodes) || []).find(n => n.id === this.selectedNodeId);
    if (!node) { this.closeDetail(); return; }
    this.renderNodeDetail(node);
    this.ensureSelectedVisible(node.id);
  };

  GraphPanel.prototype.onNodeClick = function (nodeId) {
    const data = this.data;
    if (!data) return;
    const node = (data.nodes || []).find(n => n.id === nodeId);
    if (!node) return;
    this.selectedNodeId = nodeId;
    this.detailSig = '';
    this.nodeEls.forEach((g, id) => g.classList.toggle('selected', id === nodeId));
    if (this.refs && this.refs.steps) {
      this.refs.steps.querySelectorAll('.gs-item').forEach(btn => {
        btn.classList.toggle('selected', btn.dataset.stepNode === nodeId);
      });
    }
    if (this.refs && this.refs.workspace) this.refs.workspace.classList.add('has-detail');
    this.renderNodeDetail(node);
    requestAnimationFrame(() => {
      if (!this.alive() || !this.layout) return;
      this.fitView(true);
      this.ensureSelectedVisible(nodeId);
    });
  };

  GraphPanel.prototype.focusNode = function (nodeId) {
    if (!this.layout || !this.refs || !this.refs.stage) return;
    const pos = this.layout.positions.get(nodeId);
    if (!pos) return;
    const nextK = Math.max(this.view.k, 1);
    this.view = { x: this.view.x, y: this.view.y, k: nextK };
    this.centerOnNode(pos, true);
  };

  GraphPanel.prototype.hideProgressPill = function () {
    const el = this.refs && this.refs.progress;
    if (!el) return;
    el.classList.add('hidden');
    el.innerHTML = '';
  };

  GraphPanel.prototype.updateProgressPill = function (data) {
    const el = this.refs && this.refs.progress;
    if (!el) return;
    if (!data || !data.running) { this.hideProgressPill(); return; }
    const info = progressInfo(data.progress, true);
    el.classList.remove('hidden');
    el.innerHTML = `<div class="gp-head"><span class="spinner"></span><strong>${esc(info.label)}</strong><span class="gp-percent">${info.preview ? '预览' : info.pct + '%'}</span></div>
      <div class="gp-bar"><div class="gp-fill" style="width:${info.pct}%"></div></div>
      <div class="gp-meta">
        ${info.totalAssets > 0 && info.doneAssets != null ? `<span>资产 ${info.doneAssets}/${info.totalAssets}</span>` : ''}
        ${info.totalChecks > 0 && info.doneChecks != null ? `<span>${esc(info.unitLabel)} ${info.doneChecks}/${info.totalChecks}</span>` : ''}
        ${info.currentAsset ? `<span>当前资产：${esc(info.currentAsset)}</span>` : ''}
        ${info.currentCheck ? `<span>${info.unitLabel === '指标' ? '当前指标' : '当前检查'}：${esc(info.currentCheck)}</span>` : ''}
        ${info.startedAt ? `<span>开始于 ${esc(fmtDate(info.startedAt))}</span>` : ''}
      </div>`;
  };

  GraphPanel.prototype.setOverlay = function (kind, html) {
    const el = this.refs && this.refs.overlay;
    if (!el) return;
    if (!html || kind === 'hidden') {
      el.className = 'graph-overlay hidden';
      el.innerHTML = '';
      return;
    }
    el.className = 'graph-overlay' + (kind === 'hint' ? ' hint' : '');
    el.innerHTML = html;
  };

  GraphPanel.prototype.showLoadingOverlay = function () {
    this.setOverlay('center', `<div class="graph-overlay-card graph-loading"><span class="spinner lg"></span><span>正在生成合规视图…</span></div>`);
  };

  GraphPanel.prototype.showErrorOverlay = function (msg) {
    const self = this;
    this.setOverlay('center', `<div class="graph-overlay-card"><h3>视图加载失败</h3><p>${esc(msg || '请稍后重试')}</p><button class="btn btn-primary btn-sm" data-graph-retry type="button">重试</button></div>`);
    const b = this.refs && this.refs.overlay ? this.refs.overlay.querySelector('[data-graph-retry]') : null;
    if (b) b.onclick = () => {
      self.userPannedAt = 0;
      self.refresh();
    };
  };

  GraphPanel.prototype.updateOverlay = function (data) {
    if (!this.sessionId) return;
    const nodes = (data && data.nodes) || [];
    const running = !!(data && data.running);
    if (this.mode === 'asset' && nodes.length <= 1 && !running) {
      this.setOverlay('hint', `<div class="graph-overlay-card">
        <span class="badge badge-gray">提示</span>
        <span>当前项目还没有登记资产，先到 <a href="#/assets">资产核查</a> 添加资产后即可查看测评拓扑。</span>
        <a class="btn btn-primary btn-sm" href="#/assets">去添加资产</a>
      </div>`);
      return;
    }
    if (this.mode === 'indicator' && nodes.length <= 1 && !running) {
      if (!this.hasProject) {
        this.setOverlay('hint', `<div class="graph-overlay-card">
          <span class="badge badge-gray">提示</span>
          <span>当前标准暂无可视化指标，请到 <a href="#/standards">标准库</a> 抽取指标后再查看。</span>
        </div>`);
      } else {
        this.setOverlay('hint', `<div class="graph-overlay-card">
          <span class="badge badge-gray">提示</span>
          <span>当前项目暂无可视化指标，请在 <a href="#/projects">项目管理</a> 绑定测评标准，并到 <a href="#/standards">标准库</a> 抽取指标。</span>
        </div>`);
      }
      return;
    }
    this.setOverlay('hidden', '');
  };

  GraphPanel.prototype.renderLegend = function () {
    const el = this.refs && this.refs.legend;
    if (!el) return;
    const items = [
      ['pending', '未进行 / 未测评'],
      ['running', '进行中 / 测评中'],
      ['ok', '符合 / 通过 / 已完成'],
      ['warn', '部分符合 / 警告'],
      ['fail', '不符合 / 失败'],
      ['error', '测评异常 / 异常'],
    ];
    el.innerHTML = items.map(([cls, label]) => `<span class="graph-legend-item"><span class="graph-legend-dot ${cls}"></span>${esc(label)}</span>`).join('');
  };

  GraphPanel.prototype.maybeCenterActive = function (data) {
    if (!data || !data.running || !this.layout) return;
    const activeId = data.active_node_id || '';
    if (!activeId) return;
    const pos = this.layout.positions.get(activeId);
    if (!pos) return;
    if (this.userPannedAt && Date.now() - this.userPannedAt < 10000) return;
    const prev = this.lastCenteredActive;
    if (!prev) {
      // 首次加载保持全景视图，之后活动节点切换时再自动居中
      this.lastCenteredActive = activeId;
      return;
    }
    if (activeId === prev) return;
    this.lastCenteredActive = activeId;
    if (pos.n && pos.n.type === 'project') return;
    if (Date.now() - this.lastAutoCenter < 1200) return;
    this.lastAutoCenter = Date.now();
    this.centerOnNode(pos, true);
    this.hasAutoCentered = true;
  };

  function stepStatusInfo(status) {
    return statusState({ type: 'check', status: status || 'pending' });
  }

  GraphPanel.prototype.renderSteps = function (data) {
    const el = this.refs && this.refs.steps;
    if (!el) return;
    const nodes = (data && data.nodes) || [];
    const checks = this.mode === 'asset' ? nodes.filter(n => n.type === 'check') : [];
    if (!checks.length) {
      el.classList.add('hidden');
      el.innerHTML = '';
      this.stepsSig = '';
      return;
    }
    const activeId = (data && data.active_node_id) || (checks.find(n => statusClass(n) === 'running') || {}).id || '';
    const done = checks.filter(isTerminalStatus).length;
    const asset = nodes.find(n => n.type === 'asset' && n.meta && n.meta.selected) || nodes.find(n => n.type === 'asset');
    const hasRun = !!(asset && asset.meta && asset.meta.last_run_id) || checks.some(n => statusClass(n) !== 'pending');
    const unassessed = !data.running && done === 0 && !hasRun;
    const sig = checks.map(n => n.id + ':' + (n.status || '')).join('|') + '#' + activeId + '#' + (unassessed ? 'u' : '') + '#' + (this.selectedNodeId || '');
    if (sig === this.stepsSig) return;
    const prevActive = this.lastStepActive;
    this.stepsSig = sig;
    this.lastStepActive = activeId;
    const self = this;
    el.classList.remove('hidden');
    const canReplay = !data.running && !this.replay && done > 0;
    let progressText = `未完成 ${checks.length} 项`;
    if (unassessed) progressText = '尚未执行远程核查';
    else if (data.running && done === 0) progressText = `进行中 0/${checks.length}`;
    else if (done > 0) progressText = `已进行 ${done} / ${checks.length}`;
    const action = unassessed
      ? ' <button type="button" class="gs-replay gs-assess" data-step-assess>执行远程核查</button>'
      : (canReplay ? ' <button type="button" class="gs-replay" data-step-replay>重播</button>' : '');
    el.innerHTML = `<div class="gs-head"><span class="gs-title">测评步骤</span><span class="gs-progress">${progressText}${action}</span></div>
      <div class="gs-list" role="list">${checks.map((n, i) => {
        const info = stepStatusInfo(n.status);
        const active = n.id === activeId || info.cls === 'running';
        const selected = n.id === this.selectedNodeId;
        const entering = active && prevActive && prevActive !== activeId;
        return `<button type="button" class="gs-item state-${info.cls}${active ? ' active' : ''}${selected ? ' selected' : ''}${entering ? ' entering' : ''}" data-step-node="${esc(n.id)}" role="listitem" title="${esc((n.label || '') + ' · ' + info.label)}">
          <span class="gs-index">${i + 1}</span><span class="gs-dot s-${info.cls}"></span><span class="gs-name">${esc(n.label || ('检查 ' + (i + 1)))}</span><span class="gs-state">${esc(info.label)}</span>
        </button>`;
      }).join('')}</div>`;
    el.querySelectorAll('[data-step-node]').forEach(btn => {
      btn.onclick = () => {
        self.onNodeClick(btn.dataset.stepNode);
        self.ensureSelectedVisible(btn.dataset.stepNode);
      };
    });
    const replayBtn = el.querySelector('[data-step-replay]');
    if (replayBtn) replayBtn.onclick = () => {
      if (!self.lastRawData) return;
      const rk = self.replayKeyFor(self.lastRawData);
      if (rk) self.startReplay(self.lastRawData, rk);
    };
    const assessBtn = el.querySelector('[data-step-assess]');
    if (assessBtn) assessBtn.onclick = () => {
      if (typeof self.opts.onAssess === 'function') self.opts.onAssess(self.lastRawData);
      else location.hash = '#/assets';
    };
  };

  GraphPanel.prototype.stopReplay = function () {
    if (this.replay && this.replay.timer) clearTimeout(this.replay.timer);
    this.replay = null;
  };

  GraphPanel.prototype.clearAutoReplay = function () {
    if (this.autoTimer) {
      clearTimeout(this.autoTimer);
      this.autoTimer = null;
    }
  };

  GraphPanel.prototype.replayKeyFor = function (data) {
    if (!data) return '';
    const nodes = data.nodes || [];
    if (this.mode === 'indicator') {
      const inds = nodes.filter(n => n.type === 'indicator');
      if (!inds.length || !inds.some(isTerminalStatus)) return '';
      const sig = inds.map(n => n.id + ':' + (n.status || '')).join(',');
      return [this.sessionId, 'indicator', data.standard_id || '', data.batch_id || '', sig].join('|');
    }
    const checks = nodes.filter(n => n.type === 'check');
    if (!checks.length) return '';
    const asset = nodes.find(n => n.type === 'asset' && n.meta && n.meta.selected) || nodes.find(n => n.type === 'asset');
    const assetKey = asset ? String(asset.id || '') : '';
    const runId = (asset && asset.meta && asset.meta.last_run_id) || '';
    const anyDone = checks.some(isTerminalStatus);
    if (runId) {
      return [this.sessionId, 'asset', assetKey, runId].join('|');
    }
    if (anyDone) {
      return [this.sessionId, 'asset', assetKey, checks.map(n => n.status || '').join(',')].join('|');
    }
    return '';
  };

  GraphPanel.prototype.replayDisplayData = function (raw, rp) {
    const total = rp.order.length;
    const idx = clamp(rp.idx, 0, total);
    const currentId = idx < total ? rp.order[idx] : '';
    const orderIndex = new Map(rp.order.map((id, i) => [id, i]));
    const rawNodes = raw.nodes || [];
    const indicator = !!rp.indicator;
    const preview = !!rp.preview;
    const finalMap = new Map();
    rawNodes.forEach(n => {
      if (indicator ? n.type === 'indicator' : n.type === 'check') finalMap.set(n.id, n);
    });
    const nodes = rawNodes.map(n => {
      if (indicator && n.type === 'indicator') {
        const i = orderIndex.has(n.id) ? orderIndex.get(n.id) : total;
        if (i < idx) return Object.assign({}, n, { status: (finalMap.get(n.id) || n).status });
        if (i === idx) return Object.assign({}, n, { status: 'running', meta: Object.assign({}, n.meta, { summary: '正在评估指标…' }) });
        return Object.assign({}, n, { status: '未评估' });
      }
      if (!indicator && n.type === 'check') {
        const i = orderIndex.has(n.id) ? orderIndex.get(n.id) : total;
        if (preview) {
          const meta = Object.assign({}, n.meta);
          if (i === idx) meta.summary = '待执行远程核查';
          return Object.assign({}, n, { status: 'pending', meta });
        }
        if (i < idx) return Object.assign({}, n, { status: (finalMap.get(n.id) || n).status });
        if (i === idx) return Object.assign({}, n, { status: 'running', meta: Object.assign({}, n.meta, { summary: '正在探索检查项…' }) });
        return Object.assign({}, n, { status: 'pending' });
      }
      if (indicator && n.type === 'category') {
        const catInds = rawNodes.filter(x => x.type === 'indicator' && x.group === n.label);
        const processed = catInds.filter(x => (orderIndex.has(x.id) ? orderIndex.get(x.id) : total) < idx).length;
        const hasCurrent = idx < total && catInds.some(x => x.id === currentId);
        let status = '未评估';
        if (catInds.length && processed >= catInds.length) status = '已评估';
        else if (processed > 0 || hasCurrent) status = '评估中';
        return Object.assign({}, n, {
          status,
          meta: Object.assign({}, n.meta, { evaluated_count: processed, indicator_count: catInds.length }),
        });
      }
      if (indicator && n.type === 'project' && idx < total) {
        return Object.assign({}, n, {
          status: 'running',
          meta: Object.assign({}, n.meta, { evaluated_count: idx, indicator_count: total }),
        });
      }
      if (!indicator && n.type === 'asset' && idx < total && !preview) {
        return Object.assign({}, n, { status: '测评中', progress: Math.round(idx / total * 100) });
      }
      return n;
    });
    const current = currentId ? finalMap.get(currentId) : null;
    const currentLabel = current ? (current.label || currentId) : '';
    const prefix = indicator ? '逐步评估 ' : (preview ? '待执行预览 ' : '逐步探索 ');
    const doneLabel = indicator ? '评估完成' : (preview ? '预览完成' : '探索完成');
    const progress = Object.assign({}, raw.progress, {
      running: idx < total,
      percent: total ? Math.round(idx / total * 100) : 100,
      total_checks: total,
      completed_checks: idx,
      current_check_title: currentLabel,
      label: idx < total ? (prefix + (idx + 1) + '/' + total + '：' + currentLabel) : doneLabel,
    });
    if (preview) {
      delete progress.completed_checks;
      progress.preview = true;
    }
    if (indicator) progress.unit_label = '指标';
    return Object.assign({}, raw, {
      running: idx < total,
      nodes,
      active_node_id: idx < total ? currentId : '',
      progress,
    });
  };

  GraphPanel.prototype.startReplay = function (raw, key) {
    this.stopReplay();
    this.clearAutoReplay();
    const indicator = this.mode === 'indicator';
    const nodes = raw.nodes || [];
    const orderNodes = indicator
      ? nodes.filter(n => n.type === 'indicator')
      : nodes.filter(n => n.type === 'check');
    if (!orderNodes.length) return;
    const preview = !indicator && !orderNodes.some(isTerminalStatus);
    markReplaySeen(key);
    const rp = {
      key, raw, order: orderNodes.map(n => n.id),
      idx: 0, timer: null, indicator, preview,
    };
    this.replay = rp;
    this.renderGraphData(raw, true);
    const delay = preview ? 360 : (indicator ? (rp.order.length > 24 ? 150 : 240) : 480);
    const step = () => {
      const cur = this.replay;
      if (!cur || cur !== rp || !this.alive()) return;
      cur.idx++;
      if (cur.idx >= cur.order.length) {
        this.stopReplay();
        this.renderGraphData(raw, false);
        return;
      }
      this.renderGraphData(raw, true);
      cur.timer = setTimeout(step, delay);
    };
    rp.timer = setTimeout(step, delay);
  };

  GraphPanel.prototype.scheduleAutoReplay = function (data, key) {
    this.clearAutoReplay();
    if (!key || !data || data.running || this.replay || seenReplayKeys.has(key)) return;
    this.autoTimer = setTimeout(() => {
      this.autoTimer = null;
      if (!this.alive() || this.replay || !this.lastRawData) return;
      if (this.replayKeyFor(this.lastRawData) !== key) return;
      if (this.lastRawData.running) return;
      if (seenReplayKeys.has(key)) return;
      this.startReplay(this.lastRawData, key);
    }, 420);
  };

  GraphPanel.prototype.updateStateBadge = function (data) {
    const el = this.refs && this.refs.state;
    if (!el) return;
    const nodes = (data && data.nodes) || [];
    let label = '暂无数据';
    let cls = 'pending';
    if (this.mode === 'indicator') {
      const inds = nodes.filter(n => n.type === 'indicator');
      const done = inds.filter(isTerminalStatus).length;
      if (data && data.running) { label = `评估中 ${done}/${inds.length}`; cls = 'running'; }
      else if (!inds.length) { label = '暂无指标'; cls = 'pending'; }
      else if (done === 0) { label = `待评估 0/${inds.length}`; cls = 'pending'; }
      else { label = `已评估 ${done}/${inds.length}`; cls = done >= inds.length ? 'ok' : 'warn'; }
    } else {
      const checks = nodes.filter(n => n.type === 'check');
      const done = checks.filter(isTerminalStatus).length;
      const asset = nodes.find(n => n.type === 'asset' && n.meta && n.meta.selected) || nodes.find(n => n.type === 'asset');
      const hasRun = !!(asset && asset.meta && asset.meta.last_run_id) || checks.some(n => statusClass(n) !== 'pending');
      if (data && data.running) { label = `核查中 ${done}/${checks.length}`; cls = 'running'; }
      else if (!checks.length) { label = '暂无检查项'; cls = 'pending'; }
      else if (!hasRun && done === 0) { label = `未执行 · ${checks.length} 项`; cls = 'pending'; }
      else if (done > 0) { label = `已完成 ${done}/${checks.length}`; cls = done >= checks.length ? 'ok' : 'warn'; }
      else { label = `未完成 · ${checks.length} 项`; cls = 'warn'; }
    }
    el.textContent = label;
    el.className = 'graph-state-badge s-' + cls;
  };

  GraphPanel.prototype.renderGraphData = function (data, replayFrame) {
    this.lastRawData = data;
    if (!replayFrame) {
      if (this.replay) {
        const rk = this.replayKeyFor(data);
        if (!data.running && rk && rk === this.replay.key) return;
        this.stopReplay();
      }
      const key = this.replayKeyFor(data);
      if (data.running) {
        this.sawLiveRunning = true;
      } else {
        if (this.sawLiveRunning) {
          this.sawLiveRunning = false;
          if (key) markReplaySeen(key);
        }
        this.scheduleAutoReplay(data, key);
      }
    }
    const display = replayFrame && this.replay ? this.replayDisplayData(data, this.replay) : data;
    this.data = display;
    const nodes = display.nodes || [];
    const edges = display.edges || [];
    const activeId = (display && display.active_node_id) || '';
    const activeChanged = !!activeId && activeId !== this.lastActiveNode;
    this.lastActiveNode = activeId;
    this.renderSteps(display);
    const layout = computeLayout(nodes, edges, this.mode);
    this.applyManualPositions(layout);
    this.layout = layout;
    const topoKey = [
      this.mode,
      nodes.map(n => n.id + ':' + (n.type || '')).join('|'),
      edges.map(e => (e.id || '') + ':' + e.source + '>' + e.target + ':' + (e.kind || '')).join('|'),
    ].join('#');
    const ctx = this.buildCtx();
    const topoChanged = topoKey !== this.renderedTopo;
    if (topoChanged) {
      this.rebuildSvg(nodes, edges, layout, ctx);
      this.renderedTopo = topoKey;
      const first = !this.hasRenderedOnce;
      this.hasRenderedOnce = true;
      const pannedRecently = this.userPannedAt && (Date.now() - this.userPannedAt < 15000);
      if (first || !pannedRecently) this.fitView(!first);
      else this.applyTransform();
    } else {
      this.updateSvg(nodes, edges, layout, ctx);
      this.applyTransform();
    }
    this.updateOverlay(display);
    this.updateProgressPill(display);
    this.updateStateBadge(display);
    if (activeChanged) {
      const g = this.nodeEls.get(activeId);
      if (g) {
        g.classList.add('active-enter');
        setTimeout(() => { if (g && g.isConnected) g.classList.remove('active-enter'); }, 700);
      }
    }
    this.updateDetailFromData();
    this.maybeCenterActive(display);
  };

  GraphPanel.prototype.stopTimers = function () {
    this.stopReplay();
    this.clearAutoReplay();
    this.pollToken++;
    if (this.pollTimer) { clearTimeout(this.pollTimer); this.pollTimer = null; }
    this.loadSeq++;
  };

  GraphPanel.prototype.schedulePoll = function (delay) {
    if (this.pollTimer) clearTimeout(this.pollTimer);
    const token = this.pollToken;
    this.pollTimer = setTimeout(() => {
      if (token !== this.pollToken) return;
      if (!this.alive()) return;
      this.loadGraph();
    }, delay);
  };

  GraphPanel.prototype.loadGraph = async function () {
    if (!this.alive() || !this.sessionId) return;
    if (this.pollTimer) { clearTimeout(this.pollTimer); this.pollTimer = null; }
    if (!this.hasProject) this.mode = 'indicator';
    const seq = ++this.loadSeq;
    const sessionId = this.sessionId;
    if (!this.data) this.showLoadingOverlay();
    try {
      const data = await api('/api/sessions/' + encodeURIComponent(sessionId) + '/graph?mode=' + encodeURIComponent(this.mode));
      if (seq !== this.loadSeq || !this.alive() || sessionId !== this.sessionId) return;
      this.loadError = '';
      if (data && data.mode !== undefined) {
        const nextHasProject = !!data.project_id || data.mode === 'asset';
        if (nextHasProject !== this.hasProject) {
          this.hasProject = nextHasProject;
          if (!this.hasProject) this.mode = 'indicator';
          this.syncToolbar();
        }
      }
      const wasRunning = this.lastRunning;
      const nowRunning = !!(data && data.running);
      this.lastRunning = nowRunning;
      this.running = nowRunning;
      this.renderGraphData(data || {});
      if (typeof this.opts.onRunningChange === 'function' && wasRunning !== nowRunning) {
        try { this.opts.onRunningChange(nowRunning, data); } catch (e) { /* ignore */ }
      }
      this.schedulePoll(nowRunning ? 350 : 900);
    } catch (err) {
      if (seq !== this.loadSeq || !this.alive() || sessionId !== this.sessionId) return;
      this.loadError = (err && err.message) || String(err);
      if (!this.data) {
        this.showErrorOverlay(this.loadError);
      } else if (!this.lastErrToastAt || Date.now() - this.lastErrToastAt > 8000) {
        this.lastErrToastAt = Date.now();
        toast('视图刷新失败：' + this.loadError, 'error', 4000);
      }
      this.schedulePoll(900);
    }
  };

  GraphPanel.prototype.syncToolbar = function () {
    const refs = this.refs;
    if (!refs || !refs.modeTabs) return;
    const mode = this.hasProject ? this.mode : 'indicator';
    refs.modeTabs.querySelectorAll('.graph-mode-tab').forEach(b => {
      const assetTab = b.dataset.mode === 'asset';
      const stdOnly = !this.hasProject;
      if (assetTab) {
        b.classList.toggle('hidden', stdOnly);
        b.disabled = stdOnly;
        b.setAttribute('aria-hidden', stdOnly ? 'true' : 'false');
      }
      b.classList.toggle('active', b.dataset.mode === mode);
    });
  };

  GraphPanel.prototype.bindDom = function () {
    const self = this;
    const refs = this.refs;
    if (!refs || !refs.svg) return;

    if (refs.modeTabs) {
      refs.modeTabs.querySelectorAll('.graph-mode-tab').forEach(btn => {
        btn.onclick = () => {
          if (!self.alive()) return;
          const m = btn.dataset.mode;
          if (!m || m === self.mode) return;
          if (m === 'asset' && !self.hasProject) return;
          self.mode = m;
          self.resetQueryState();
          self.clearSvg();
          self.hideProgressPill();
          self.syncToolbar();
          self.showLoadingOverlay();
          self.loadGraph();
        };
      });
    }
    if (refs.tidyBtn) {
      refs.tidyBtn.onclick = () => {
        if (!self.alive()) return;
        self.tidyLayout();
      };
    }
    if (refs.refreshBtn) {
      refs.refreshBtn.onclick = () => {
        if (!self.alive() || !self.sessionId) return;
        self.refresh();
      };
    }
    if (refs.zoom) {
      refs.zoom.querySelectorAll('button').forEach(btn => {
        btn.onclick = () => {
          const act = btn.dataset.zoom;
          const stage = self.refs && self.refs.stage;
          if (!stage) return;
          const cx = stage.clientWidth / 2;
          const cy = stage.clientHeight / 2;
          if (act === 'in') self.zoomAt(1.35, cx, cy);
          else if (act === 'out') self.zoomAt(1 / 1.35, cx, cy);
          else if (act === 'reset') self.resetManualPositions();
          else { self.userPannedAt = 0; self.lastCenteredActive = ''; self.fitView(true); }
        };
      });
    }
    if (refs.detail) {
      refs.detail.addEventListener('click', e => {
        if (e.target.closest('.graph-detail-close')) {
          e.stopPropagation();
          self.closeDetail();
        }
      });
    }

    const svg = refs.svg;
    let pan = null;
    svg.addEventListener('pointerdown', e => {
      if (e.button != null && e.button !== 0) return;
      pan = { id: e.pointerId, sx: e.clientX, sy: e.clientY, vx: self.view.x, vy: self.view.y, moved: false };
      if (refs.viewport) refs.viewport.classList.remove('gliding');
    });
    svg.addEventListener('pointermove', e => {
      if (!pan || e.pointerId !== pan.id) return;
      const dx = e.clientX - pan.sx;
      const dy = e.clientY - pan.sy;
      if (!pan.moved && Math.abs(dx) + Math.abs(dy) > 4) {
        pan.moved = true;
        svg.classList.add('panning');
        try { svg.setPointerCapture(pan.id); } catch (err) { /* ignore */ }
      }
      if (!pan.moved) return;
      e.preventDefault();
      self.view = { x: pan.vx + dx, y: pan.vy + dy, k: self.view.k };
      self.userPannedAt = Date.now();
      self.applyTransform();
    });
    const endPan = e => {
      if (!pan) return;
      if (e && e.pointerId != null && e.pointerId !== pan.id) return;
      const moved = pan.moved;
      const pid = pan.id;
      pan = null;
      svg.classList.remove('panning');
      try { if (pid != null) svg.releasePointerCapture(pid); } catch (err) { /* ignore */ }
      if (moved) {
        self.suppressClick = true;
        setTimeout(() => { self.suppressClick = false; }, 30);
      }
    };
    svg.addEventListener('pointerup', endPan);
    svg.addEventListener('pointercancel', endPan);
    svg.addEventListener('lostpointercapture', () => {
      if (pan) { pan = null; svg.classList.remove('panning'); }
    });
    svg.addEventListener('wheel', e => {
      e.preventDefault();
      const rect = svg.getBoundingClientRect();
      const cx = e.clientX - rect.left;
      const cy = e.clientY - rect.top;
      const factor = e.deltaY < 0 ? 1.12 : 1 / 1.12;
      self.zoomAt(factor, cx, cy);
    }, { passive: false });
    svg.addEventListener('click', e => {
      if (self.suppressClick) return;
      if (e.target === svg || e.target === refs.viewport || e.target === refs.edgeLayer || e.target === refs.nodeLayer) {
        self.closeDetail();
      }
    });
  };

  App.GraphPanel = GraphPanel;
  App.GraphPanel.mount = function (container, opts) {
    return new GraphPanel(container, opts).mount();
  };
})();
