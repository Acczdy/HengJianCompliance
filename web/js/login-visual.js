/* Login visual: animated topology / radar / data rain / flow grid on the brand panel. */
(function () {
  const ORDER = ['topology', 'radar', 'matrix', 'wave'];
  const LABELS = { topology: '资产拓扑', radar: '合规雷达', matrix: '数据流', wave: '指标波纹' };
  const STORAGE_KEY = 'zhijian.loginVisual';
  const REDUCED = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  let root = null;
  let canvas = null;
  let ctx = null;
  let scene = 'topology';
  let raf = 0;
  let last = 0;
  let w = 0, h = 0, dpr = 1;
  let observer = null;
  let state = null;
  let pointer = { x: 0.5, y: 0.5, tx: 0.5, ty: 0.5 };

  function rand(a, b) { return a + Math.random() * (b - a); }
  function recall() {
    try { return localStorage.getItem(STORAGE_KEY); } catch (e) { return null; }
  }
  function remember(name) {
    try { localStorage.setItem(STORAGE_KEY, name); } catch (e) { /* ignore */ }
  }

  function resize() {
    if (!canvas || !canvas.isConnected) return;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 2 || rect.height < 2) return;
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    w = rect.width;
    h = rect.height;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    initScene();
    if (REDUCED) drawFrame(0);
  }

  function initScene() {
    if (scene === 'topology') {
      const n = Math.max(18, Math.min(42, Math.round(w * h / 15000)));
      state = {
        nodes: Array.from({ length: n }, () => ({
          x: Math.random() * w, y: Math.random() * h,
          vx: rand(-7, 7), vy: rand(-7, 7), r: rand(1.4, 3.2), phase: Math.random() * Math.PI * 2,
        })),
      };
    } else if (scene === 'radar') {
      state = {
        angle: 0,
        blips: Array.from({ length: 9 }, () => ({
          a: Math.random() * Math.PI * 2, d: rand(0.25, 0.86), s: rand(0.4, 1),
        })),
      };
    } else if (scene === 'matrix') {
      const size = 15;
      const cols = Math.ceil(w / size);
      state = {
        size,
        cols: Array.from({ length: cols }, () => ({
          y: Math.random() * h, speed: rand(24, 68), len: Math.round(rand(5, 13)), chars: [],
        })),
      };
    } else {
      state = { t: 0 };
    }
  }

  function strokeLine(x1, y1, x2, y2, alpha, color) {
    ctx.strokeStyle = color || `rgba(148, 163, 184, ${alpha})`;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.lineTo(x2, y2);
    ctx.stroke();
  }

  function drawFrame(dt) {
    if (!ctx) return;
    ctx.clearRect(0, 0, w, h);
    if (scene === 'topology') drawTopology(dt);
    else if (scene === 'radar') drawRadar(dt);
    else if (scene === 'matrix') drawMatrix(dt);
    else drawWave(dt);
  }

  function drawTopology(dt) {
    const nodes = state.nodes;
    for (const n of nodes) {
      n.x += n.vx * dt;
      n.y += n.vy * dt;
      if (n.x < -20) n.x = w + 20; else if (n.x > w + 20) n.x = -20;
      if (n.y < -20) n.y = h + 20; else if (n.y > h + 20) n.y = -20;
      n.phase += dt * 0.9;
    }
    const maxDist = Math.min(210, Math.max(130, w * 0.24));
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[i].x - nodes[j].x;
        const dy = nodes[i].y - nodes[j].y;
        const d = Math.hypot(dx, dy);
        if (d < maxDist) {
          const a = (1 - d / maxDist) * 0.24;
          strokeLine(nodes[i].x, nodes[i].y, nodes[j].x, nodes[j].y, a.toFixed(3));
        }
      }
    }
    for (const n of nodes) {
      const pulse = 0.55 + 0.35 * Math.sin(n.phase);
      ctx.fillStyle = `rgba(203, 213, 225, ${(0.26 + pulse * 0.34).toFixed(3)})`;
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fill();
      if (n.r > 2.7) {
        ctx.strokeStyle = `rgba(96, 165, 250, ${(0.12 + pulse * 0.14).toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r + 5 + pulse * 2, 0, Math.PI * 2);
        ctx.stroke();
      }
    }
    // A subtle highlighted path anchored to pointer for depth.
    const mx = pointer.x * w, my = pointer.y * h;
    for (const n of nodes) {
      const d = Math.hypot(n.x - mx, n.y - my);
      if (d < 170) strokeLine(n.x, n.y, mx, my, ((1 - d / 170) * 0.12).toFixed(3), 'rgba(147, 197, 253, ALPHA)'.replace('ALPHA', ((1 - d / 170) * 0.15).toFixed(3)));
    }
  }

  function drawRadar(dt) {
    const cx = w * 0.5, cy = h * 0.5;
    const maxR = Math.min(w, h) * 0.62;
    ctx.save();
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.16)';
    ctx.lineWidth = 1;
    for (let i = 1; i <= 6; i++) {
      ctx.beginPath();
      ctx.arc(cx, cy, (maxR * i) / 6, 0, Math.PI * 2);
      ctx.stroke();
    }
    strokeLine(cx - maxR, cy, cx + maxR, cy, 'rgba(148, 163, 184, 0.12)');
    strokeLine(cx, cy - maxR, cx, cy + maxR, 'rgba(148, 163, 184, 0.12)');
    state.angle += dt * 0.55;
    const a = state.angle;
    const grad = ctx.createConicGradient ? ctx.createConicGradient(a - 1.1, cx, cy) : null;
    if (grad) {
      grad.addColorStop(0, 'rgba(96, 165, 250, 0)');
      grad.addColorStop(0.72, 'rgba(96, 165, 250, 0.02)');
      grad.addColorStop(1, 'rgba(147, 197, 253, 0.22)');
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.arc(cx, cy, maxR, a - 1.1, a);
      ctx.closePath();
      ctx.fill();
    }
    ctx.strokeStyle = 'rgba(191, 219, 254, 0.45)';
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.lineTo(cx + Math.cos(a) * maxR, cy + Math.sin(a) * maxR);
    ctx.stroke();
    for (const b of state.blips) {
      const diff = Math.abs(((a - b.a) % (Math.PI * 2) + Math.PI * 2) % (Math.PI * 2));
      const glow = Math.max(0, 1 - Math.min(diff, Math.PI * 2 - diff) / 1.5);
      const x = cx + Math.cos(b.a) * maxR * b.d;
      const y = cy + Math.sin(b.a) * maxR * b.d;
      ctx.fillStyle = `rgba(147, 197, 253, ${(0.14 + glow * 0.55 * b.s).toFixed(3)})`;
      ctx.beginPath();
      ctx.arc(x, y, 2.1 + glow * 2, 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.fillStyle = 'rgba(203, 213, 225, 0.55)';
    ctx.beginPath();
    ctx.arc(cx, cy, 3, 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();
  }

  const GLYPHS = '01ABCDEF<>{}#$%&+=/';
  function drawMatrix(dt) {
    const { size, cols } = state;
    ctx.font = `12px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace`;
    ctx.textAlign = 'center';
    for (let ci = 0; ci < cols.length; ci++) {
      const col = cols[ci];
      col.y += col.speed * dt;
      if (col.y > h + col.len * size) {
        col.y = -rand(20, 180);
        col.speed = rand(24, 68);
        col.len = Math.round(rand(5, 13));
      }
      for (let i = 0; i < col.len; i++) {
        const y = col.y - i * size;
        if (y < -size || y > h + size) continue;
        const fade = 1 - i / col.len;
        if (i === 0) ctx.fillStyle = 'rgba(226, 232, 240, 0.62)';
        else ctx.fillStyle = `rgba(148, 163, 184, ${(0.08 + fade * 0.2).toFixed(3)})`;
        const ch = GLYPHS[(ci * 7 + i * 11 + Math.floor(col.y / 13 + ci)) % GLYPHS.length];
        ctx.fillText(ch, ci * size + size / 2, y);
      }
    }
  }

  function drawWave(dt) {
    state.t += dt;
    const rows = 9;
    for (let r = 0; r < rows; r++) {
      const baseY = h * (0.14 + (r / (rows - 1)) * 0.72);
      const amp = 10 + r * 2.2;
      ctx.strokeStyle = `rgba(148, 163, 184, ${(0.09 + (r / rows) * 0.13).toFixed(3)})`;
      ctx.lineWidth = 1;
      ctx.beginPath();
      for (let x = -10; x <= w + 10; x += 10) {
        const y = baseY + Math.sin(x * 0.015 + state.t * (0.45 + r * 0.04) + r * 0.8) * amp
          + Math.cos(x * 0.007 - state.t * 0.3) * amp * 0.35;
        if (x === -10) ctx.moveTo(x, y); else ctx.lineTo(x, y);
      }
      ctx.stroke();
    }
    const mx = pointer.x * w, my = pointer.y * h;
    ctx.fillStyle = 'rgba(147, 197, 253, 0.28)';
    for (let i = 0; i < 7; i++) {
      const x = (mx + Math.cos(state.t * 0.4 + i) * (30 + i * 14)) % w;
      const y = (my + Math.sin(state.t * 0.5 + i * 1.2) * (22 + i * 10) + h) % h;
      ctx.beginPath();
      ctx.arc(x, y, 1.6, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function loop(ts) {
    if (!canvas || !canvas.isConnected) return;
    const dt = Math.min(0.05, last ? (ts - last) / 1000 : 0.016);
    last = ts;
    pointer.x += (pointer.tx - pointer.x) * Math.min(1, dt * 4);
    pointer.y += (pointer.ty - pointer.y) * Math.min(1, dt * 4);
    drawFrame(dt);
    raf = requestAnimationFrame(loop);
  }

  function start() {
    if (raf || REDUCED) return;
    last = 0;
    raf = requestAnimationFrame(loop);
  }
  function stop() {
    if (raf) cancelAnimationFrame(raf);
    raf = 0;
  }

  function applyScene(name) {
    scene = ORDER.includes(name) ? name : ORDER[0];
    if (root) root.setAttribute('data-visual', scene);
    if (w && h) { initScene(); if (REDUCED) drawFrame(0); }
    const btn = root && root.querySelector('[data-login-visual-shuffle]');
    if (btn) {
      const text = `切换背景（当前：${LABELS[scene] || scene}）`;
      btn.setAttribute('title', text);
      btn.setAttribute('aria-label', text);
    }
  }

  function shuffle() {
    const next = ORDER[(ORDER.indexOf(scene) + 1) % ORDER.length];
    remember(next);
    applyScene(next);
    const btn = root && root.querySelector('[data-login-visual-shuffle]');
    if (btn) {
      btn.classList.remove('is-spinning');
      void btn.offsetWidth;
      btn.classList.add('is-spinning');
    }
  }

  function destroy() {
    stop();
    if (observer) { observer.disconnect(); observer = null; }
    root = null; canvas = null; ctx = null; state = null;
  }

  function init(authRoot) {
    destroy();
    root = (authRoot && authRoot.querySelector('.login-visual')) || document.querySelector('.login-visual');
    canvas = root && root.querySelector('.auth-visual-canvas');
    if (!root || !canvas) return;
    ctx = canvas.getContext('2d');
    const onMove = e => {
      const rect = root.getBoundingClientRect();
      pointer.tx = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
      pointer.ty = Math.max(0, Math.min(1, (e.clientY - rect.top) / rect.height));
    };
    root.onpointermove = onMove;
    root.onpointerleave = () => { pointer.tx = 0.5; pointer.ty = 0.5; };
    const btn = root.querySelector('[data-login-visual-shuffle]');
    if (btn) btn.onclick = shuffle;
    if ('ResizeObserver' in window) {
      observer = new ResizeObserver(() => resize());
      observer.observe(root);
    } else {
      window.addEventListener('resize', resize);
    }
    resize();
    applyScene(recall() || ORDER[0]);
    if (document.hidden) { stop(); } else { start(); }
    document.onvisibilitychange = () => {
      if (!root || !root.isConnected) return;
      if (document.hidden) stop(); else start();
    };
  }

  window.App = window.App || {};
  App.LoginVisual = { init, destroy, shuffle, apply: applyScene, variants: ORDER.slice() };
})();
