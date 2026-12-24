/* global window, document, location, fetch */
(function () {
  function escAuth(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }

  async function getStatus() {
    const res = await fetch('/api/auth/status', { headers: { Accept: 'application/json' } });
    if (!res.ok) throw new Error(`请求失败 (${res.status})`);
    return res.json();
  }

  function closeAuth() {
    if (App.LoginVisual) App.LoginVisual.destroy();
    const root = document.getElementById('auth-root');
    if (root) root.remove();
    document.body.classList.remove('auth-locked');
  }

  function termsTitle(disclaimer) {
    const t = String((disclaimer && disclaimer.title) || '使用须知').replace(/^《|》$/g, '');
    return t || '使用须知';
  }

  function renderAuth(status, initialError) {
    App.authRedirecting = true;
    const mode = status && status.setup_required ? 'setup' : 'login';
    const disclaimer = (status && status.disclaimer) || { version: '', title: '使用须知', content: '' };
    const tTitle = termsTitle(disclaimer);
    let root = document.getElementById('auth-root');
    if (!root) {
      root = document.createElement('div');
      root.id = 'auth-root';
      document.body.appendChild(root);
    }
    document.body.classList.add('auth-locked');
    root.className = 'auth-screen';
    root.innerHTML = `
      <main class="auth-card auth-panel" aria-label="衡鉴合规测评">
        <section class="login-visual auth-visual" aria-label="衡鉴合规测评品牌展示">
          <div class="auth-visual-grid" aria-hidden="true"></div>
          <canvas class="auth-visual-canvas" aria-hidden="true"></canvas>
          <div class="auth-visual-top">
            <div class="brand-mark">
              <img src="/logo.svg" alt="衡鉴合规测评" />
            </div>
            <span>衡鉴合规测评</span>
          </div>
          <div class="auth-visual-center">
            <span class="auth-visual-eyebrow">COMPLIANCE ASSESSMENT AGENT</span>
            <h1>合规测评<br>从标准到证据</h1>
            <p>标准指标 · 项目材料 · 资产核查 · 整体报告</p>
            <div class="auth-visual-chips" aria-label="平台能力">
              <span>等保测评</span><span>数据安全评估</span><span>资产远程核查</span><span>本地脱敏网关</span>
            </div>
          </div>
          <div class="auth-visual-bottom">
            <span class="auth-visual-status"><i></i>本地服务已就绪</span>
            <button type="button" class="auth-visual-shuffle" data-login-visual-shuffle title="切换背景" aria-label="切换背景">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 1 1-2.64-6.36"></path><polyline points="21 3 21 9 15 9"></polyline></svg>
            </button>
          </div>
        </section>
        <section class="auth-workspace">
          <div class="auth-workspace-content">
            <div class="auth-brand-header">
              <span class="auth-kicker">安全访问</span>
              <h2 class="auth-title" id="auth-title">${mode === 'setup' ? '初始化管理员账号' : '登录'}</h2>
            </div>
            <p class="auth-subtitle">${mode === 'setup' ? '设置首个管理员账号与密码，阅读并同意《' + escAuth(tTitle) + '》后进入系统' : '输入账号和密码进入衡鉴合规测评工作台'}</p>
            <form class="auth-form" id="auth-form" novalidate>
              <div class="field">
                <label for="auth-input-username">用户名</label>
                <input type="text" id="auth-input-username" name="username" autocomplete="username" maxlength="32" placeholder="输入用户名" />
              </div>
              <div class="field">
                <label for="auth-input-password">密码${mode === 'setup' ? '（至少 8 位）' : ''}</label>
                <div class="password-input-wrapper">
                  <input type="password" id="auth-input-password" name="password" autocomplete="${mode === 'setup' ? 'new-password' : 'current-password'}" placeholder="输入登录密码" />
                  <button type="button" class="password-toggle" id="auth-password-toggle" aria-label="显示密码" tabindex="-1">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
                  </button>
                </div>
              </div>
              ${mode === 'setup' ? `
              <div class="field">
                <label for="auth-input-confirm">确认密码</label>
                <input type="password" id="auth-input-confirm" name="confirm_password" autocomplete="new-password" placeholder="再次输入密码" />
              </div>` : ''}
              <label class="auth-check auth-check-terms">
                <input type="checkbox" id="auth-agree" />
                <span>我已阅读并同意<button type="button" class="auth-terms-link" id="auth-terms-open">《${escAuth(tTitle)}》</button></span>
              </label>
              <div class="auth-error" id="auth-error"${initialError ? '' : ' hidden'}>${escAuth(initialError || '')}</div>
              <button class="btn auth-submit" id="auth-submit" type="submit" disabled>
                <span>${mode === 'setup' ? '初始化并登录' : '登录'}</span>
                <svg class="auth-submit-arrow" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14"/><path d="m13 6 6 6-6 6"/></svg>
              </button>
            </form>
          </div>
        </section>
      </main>
      <div class="auth-terms-modal hidden" id="auth-terms-modal" role="dialog" aria-modal="true" aria-labelledby="auth-terms-title">
        <div class="auth-terms-dialog">
          <div class="auth-terms-head">
            <div>
              <h3 id="auth-terms-title">衡鉴合规测评《${escAuth(tTitle)}》</h3>
              <p>版本 ${escAuth(disclaimer.version || '')} · 请完整阅读全部条款后确认</p>
            </div>
            <button type="button" class="auth-terms-close" id="auth-terms-close" aria-label="关闭">×</button>
          </div>
          <div class="auth-terms-body" id="auth-terms-body" tabindex="0">${escAuth(disclaimer.content || '')}</div>
          <div class="auth-terms-foot">
            <span class="auth-terms-hint" id="auth-terms-hint">请滚动阅读至底部</span>
            <button type="button" class="btn btn-primary" id="auth-terms-agree" disabled>我已阅读并同意全部条款</button>
          </div>
        </div>
      </div>`;

    const form = root.querySelector('#auth-form');
    const userInput = root.querySelector('#auth-input-username');
    const passInput = root.querySelector('#auth-input-password');
    const confirmInput = root.querySelector('#auth-input-confirm');
    const agreeInput = root.querySelector('#auth-agree');
    const errorEl = root.querySelector('#auth-error');
    const submitBtn = root.querySelector('#auth-submit');
    const termsModal = root.querySelector('#auth-terms-modal');
    const termsBody = root.querySelector('#auth-terms-body');
    const termsHint = root.querySelector('#auth-terms-hint');
    const termsAgree = root.querySelector('#auth-terms-agree');
    let busy = false;

    const pwdToggle = root.querySelector('#auth-password-toggle');
    if (pwdToggle) {
      pwdToggle.onclick = () => {
        const show = passInput.type === 'password';
        passInput.type = show ? 'text' : 'password';
        pwdToggle.setAttribute('aria-label', show ? '隐藏密码' : '显示密码');
      };
    }

    const showError = msg => {
      errorEl.textContent = msg;
      errorEl.hidden = false;
    };
    const sync = () => {
      const username = userInput.value.trim();
      const password = passInput.value;
      const agreed = agreeInput.checked;
      let valid = !!username && !!password && agreed;
      if (mode === 'setup') {
        valid = username.length >= 2 && password.length >= 8 && confirmInput.value === password && agreed;
      }
      submitBtn.disabled = busy || !valid;
    };
    [userInput, passInput, confirmInput, agreeInput].forEach(el => {
      if (!el) return;
      el.addEventListener('input', sync);
      el.addEventListener('change', sync);
    });

    const updateTermsState = () => {
      const atBottom = termsBody.scrollHeight - termsBody.scrollTop - termsBody.clientHeight <= 8;
      termsAgree.disabled = !atBottom;
      termsHint.textContent = atBottom ? '已阅读全部条款' : '请滚动阅读至底部';
    };
    const openTerms = () => {
      termsModal.classList.remove('hidden');
      termsBody.scrollTop = 0;
      updateTermsState();
      termsBody.focus();
    };
    const closeTerms = () => termsModal.classList.add('hidden');
    const termsOpenBtn = root.querySelector('#auth-terms-open');
    if (termsOpenBtn) termsOpenBtn.onclick = e => { e.preventDefault(); openTerms(); };
    const termsCloseBtn = root.querySelector('#auth-terms-close');
    if (termsCloseBtn) termsCloseBtn.onclick = closeTerms;
    termsBody.addEventListener('scroll', updateTermsState);
    termsAgree.onclick = () => {
      agreeInput.checked = true;
      sync();
      closeTerms();
    };
    termsModal.addEventListener('click', e => { if (e.target === termsModal) closeTerms(); });

    form.onsubmit = async e => {
      e.preventDefault();
      if (busy) return;
      sync();
      if (submitBtn.disabled) return;
      busy = true;
      sync();
      errorEl.hidden = true;
      const payload = {
        username: userInput.value.trim(),
        password: passInput.value,
        accepted_disclaimer: true,
      };
      if (mode === 'setup') payload.confirm_password = confirmInput.value;
      try {
        const res = await fetch(`/api/auth/${mode}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        let data = {};
        try { data = await res.json(); } catch (err) { data = {}; }
        if (!res.ok) {
          if (mode === 'login' && /初始化/.test(data.error || '')) {
            try {
              const st = await getStatus();
              if (st && st.setup_required) { renderAuth(st); return; }
            } catch (err) { /* fall through to inline error */ }
          }
          showError(data.error || `请求失败 (${res.status})`);
          busy = false;
          sync();
          return;
        }
        location.reload();
      } catch (err) {
        showError('网络异常，请重试');
        busy = false;
        sync();
      }
    };

    if (App.LoginVisual) App.LoginVisual.init(root);
    userInput.focus();
  }

  function openPasswordModal() {
    if (typeof openModal !== 'function') return;
    openModal({
      title: '修改密码',
      html: `
        <div class="field"><label>原密码</label><input id="pw-old" type="password" autocomplete="current-password" placeholder="输入原密码" /></div>
        <div class="field"><label>新密码（至少 8 位）</label><input id="pw-new" type="password" autocomplete="new-password" placeholder="输入新密码" /></div>
        <div class="field"><label>确认新密码</label><input id="pw-confirm" type="password" autocomplete="new-password" placeholder="再次输入新密码" /></div>`,
      footer: `<button class="btn" id="pw-cancel" type="button">取消</button><button class="btn btn-primary" id="pw-save" type="button">保存密码</button>`,
      onMount(root) {
        const cancel = root.querySelector('#pw-cancel');
        const save = root.querySelector('#pw-save');
        if (cancel) cancel.onclick = () => closeModal();
        if (save) save.onclick = async () => {
          const oldPassword = root.querySelector('#pw-old').value;
          const newPassword = root.querySelector('#pw-new').value;
          const confirm = root.querySelector('#pw-confirm').value;
          if (!oldPassword || !newPassword) { toast('请填写完整密码信息', 'info'); return; }
          if (newPassword.length < 8) { toast('新密码至少 8 位', 'error'); return; }
          if (newPassword !== confirm) { toast('两次输入的新密码不一致', 'error'); return; }
          save.disabled = true; save.innerHTML = '<span class="spinner"></span>保存中';
          try {
            await api('/api/auth/password', { method: 'POST', body: { old_password: oldPassword, new_password: newPassword } });
            closeModal();
            toast('密码已修改', 'success');
          } catch (err) {
            save.disabled = false; save.textContent = '保存密码';
            toast(err.message || String(err), 'error');
          }
        };
      },
    });
  }

  function observeViewPermissions() {
    if (!window.MutationObserver) return;
    const view = document.getElementById('view');
    if (!view || App._permObserver) return;
    App._permObserver = new MutationObserver(() => { if (App.applyPermissions) App.applyPermissions(); });
    App._permObserver.observe(view, { childList: true, subtree: true });
  }

  function bindAuthUser() {
    const auth = App.state.auth || {};
    const isAdmin = auth.role === 'admin';
    document.body.classList.toggle('role-admin', isAdmin);
    document.body.classList.toggle('role-user', !isAdmin);
    if (App.applyPermissions) App.applyPermissions();
    observeViewPermissions();
    const nameEl = document.getElementById('auth-username');
    if (nameEl) nameEl.textContent = auth.username || '';
    const avatarEl = document.getElementById('auth-avatar');
    if (avatarEl) avatarEl.textContent = Array.from(auth.username || '?')[0]?.toUpperCase() || '?';
    const roleEl = document.getElementById('auth-role');
    if (roleEl) {
      roleEl.textContent = isAdmin ? '管理员' : '普通用户';
      roleEl.className = 'user-role ' + (isAdmin ? 'role-admin' : 'role-user');
    }
    const toggleBtn = document.getElementById('auth-user-toggle');
    const userMenu = document.getElementById('auth-user-menu');
    const setMenuOpen = open => {
      if (!userMenu || !toggleBtn) return;
      userMenu.classList.toggle('hidden', !open);
      toggleBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
      toggleBtn.classList.toggle('open', open);
    };
    if (toggleBtn && userMenu) {
      toggleBtn.onclick = e => {
        e.stopPropagation();
        setMenuOpen(userMenu.classList.contains('hidden'));
      };
      if (!App._userMenuDocBound) {
        App._userMenuDocBound = true;
        document.addEventListener('click', e => {
          const menu = document.getElementById('auth-user-menu');
          const trigger = document.getElementById('auth-user-toggle');
          if (!menu || menu.classList.contains('hidden')) return;
          if (menu.contains(e.target) || trigger.contains(e.target)) return;
          menu.classList.add('hidden');
          if (trigger) { trigger.setAttribute('aria-expanded', 'false'); trigger.classList.remove('open'); }
        });
        document.addEventListener('keydown', e => {
          if (e.key !== 'Escape') return;
          const menu = document.getElementById('auth-user-menu');
          const trigger = document.getElementById('auth-user-toggle');
          if (menu && !menu.classList.contains('hidden')) {
            menu.classList.add('hidden');
            if (trigger) { trigger.setAttribute('aria-expanded', 'false'); trigger.classList.remove('open'); }
          }
        });
      }
    }
    const btn = document.getElementById('auth-logout');
    if (btn) {
      btn.onclick = async () => {
        setMenuOpen(false);
        btn.disabled = true;
        try {
          await fetch('/api/auth/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' } });
        } catch (err) { /* reload regardless */ }
        location.reload();
      };
    }
    const pwdBtn = document.getElementById('auth-password-btn');
    if (pwdBtn) pwdBtn.onclick = () => { setMenuOpen(false); openPasswordModal(); };
  }

  App.ensureAuth = async function () {
    let status;
    try {
      status = await getStatus();
    } catch (err) {
      renderAuth(null, '无法连接服务');
      return false;
    }
    if (status.setup_required || !status.authenticated) {
      renderAuth(status);
      return false;
    }
    closeAuth();
    App.authRedirecting = false;
    App.state.auth = {
      username: status.username || '',
      role: status.role || 'user',
      permissions: Array.isArray(status.permissions) ? status.permissions : [],
      disclaimer_version: status.disclaimer ? status.disclaimer.version : '',
    };
    bindAuthUser();
    return true;
  };

  App.showAuth = async function (status) {
    App.authRedirecting = true;
    if (status) {
      renderAuth(status);
      return false;
    }
    try {
      renderAuth(await getStatus());
    } catch (err) {
      renderAuth(null, '无法连接服务');
    }
    return false;
  };

  App.bindAuthUser = bindAuthUser;
})();
