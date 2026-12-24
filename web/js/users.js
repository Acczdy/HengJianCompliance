/* User management: admin creates/edits/disables/deletes accounts */
(function () {
  const S = { users: [], groups: [], defaultPerms: [], loading: false };

  function roleLabel(role) { return role === 'admin' ? '管理员' : '普通用户'; }
  function roleBadge(role) {
    return `<span class="badge ${role === 'admin' ? 'badge-blue' : 'badge-gray'}">${roleLabel(role)}</span>`;
  }
  function selfName() { return (App.state.auth && App.state.auth.username) || ''; }
  function permLabels() {
    const map = {};
    (S.groups || []).forEach(g => (g.items || []).forEach(it => { map[it.key] = it.label; }));
    return map;
  }
  function permissionSummary(u) {
    if (u.role === 'admin') return '<span class="badge badge-blue">全部权限</span>';
    const perms = Array.isArray(u.permissions) ? u.permissions : [];
    const map = permLabels();
    if (!perms.length) return '<span class="muted">无权限</span>';
    const shown = perms.slice(0, 4).map(k => `<span class="badge badge-gray">${esc(map[k] || k)}</span>`).join('');
    const more = perms.length > 4 ? `<span class="badge badge-gray" title="${esc(perms.map(k => map[k] || k).join('、'))}">+${perms.length - 4}</span>` : '';
    return `<div class="user-perm-tags">${shown}${more}</div>`;
  }
  function permissionGroupsHtml(checked) {
    const set = new Set(checked || []);
    return (S.groups || []).map(g => `<div class="perm-group">
      <div class="perm-group-title">${esc(g.group)}</div>
      <div class="perm-grid">${(g.items || []).map(it => `<label class="checkbox perm-item"><input type="checkbox" name="user-perm" value="${esc(it.key)}" ${set.has(it.key) ? 'checked' : ''}/> ${esc(it.label)}</label>`).join('')}</div>
    </div>`).join('');
  }

  async function loadUsers() {
    S.loading = true;
    try {
      const data = await api('/api/users');
      S.users = data.users || [];
      S.groups = data.permission_groups || [];
      S.defaultPerms = data.default_user_permissions || [];
    } finally {
      S.loading = false;
    }
    render();
  }

  function render() {
    const body = document.getElementById('users-body');
    const count = document.getElementById('users-count');
    if (!body) return;
    if (count) count.textContent = `共 ${S.users.length} 个账号`;
    if (!S.users.length) {
      body.innerHTML = `<div class="empty"><h3>还没有用户</h3><p>创建普通用户账号并分配角色。</p></div>`;
      return;
    }
    const me = selfName();
    body.innerHTML = `<div class="table-wrap users-table-wrap"><table class="users-table">
      <thead><tr><th>用户名</th><th>角色</th><th>状态</th><th>权限</th><th>使用须知确认</th><th>创建时间</th><th>操作</th></tr></thead>
      <tbody>${S.users.map(u => {
        const self = u.username === me;
        return `<tr>
          <td><span class="user-name-cell">${esc(u.username)}</span>${self ? '<span class="badge badge-gray">当前账号</span>' : ''}</td>
          <td>${roleBadge(u.role)}</td>
          <td>${u.disabled ? '<span class="badge badge-red">已停用</span>' : '<span class="badge badge-green">启用</span>'}</td>
          <td>${permissionSummary(u)}</td>
          <td>${u.disclaimer_accepted_at ? `${esc(fmtDate(u.disclaimer_accepted_at))}${u.disclaimer_version ? ` · ${esc(u.disclaimer_version)}` : ''}` : '<span class="muted">未确认</span>'}</td>
          <td>${esc(fmtDate(u.created_at))}</td>
          <td><div class="table-actions">
            <button class="btn btn-sm" data-act="edit" data-user="${esc(u.username)}" type="button">编辑</button>
            ${self ? '' : `<button class="btn btn-sm danger-text" data-act="delete" data-user="${esc(u.username)}" type="button">删除</button>`}
          </div></td>
        </tr>`;
      }).join('')}</tbody></table></div>`;
    body.querySelectorAll('[data-act="edit"]').forEach(btn => {
      btn.onclick = () => openUserModal(S.users.find(u => u.username === btn.dataset.user));
    });
    body.querySelectorAll('[data-act="delete"]').forEach(btn => {
      btn.onclick = async () => {
        const username = btn.dataset.user;
        const ok = await confirmDialog('删除用户', `确定删除用户“${username}”吗？其登录会话将立即失效。`, '删除');
        if (!ok) return;
        try {
          await api('/api/users/' + encodeURIComponent(username), { method: 'DELETE' });
          toast('用户已删除', 'success');
          await loadUsers();
        } catch (err) { toast(err.message || String(err), 'error'); }
      };
    });
  }

  function openUserModal(user) {
    const editing = !!user;
    const self = editing && user.username === selfName();
    openModal({
      title: editing ? '编辑用户' : '新建用户',
      html: `
        <div class="field"><label>用户名 <span class="req">*</span></label><input id="user-name" type="text" value="${esc(editing ? user.username : '')}" ${editing ? 'disabled' : ''} placeholder="2-32 个字符" maxlength="32" /></div>
        ${editing ? '' : `<div class="field"><label>初始密码 <span class="req">*</span></label><input id="user-password" type="password" autocomplete="new-password" placeholder="至少 8 位" /></div>`}
        <div class="field"><label>角色</label><select id="user-role" ${self ? 'disabled' : ''}>
          <option value="user" ${(!editing || user.role !== 'admin') ? 'selected' : ''}>普通用户</option>
          <option value="admin" ${(editing && user.role === 'admin') ? 'selected' : ''}>管理员</option>
        </select><div class="hint">普通用户按勾选的模块权限访问系统；管理员自动拥有全部权限。</div></div>
        <div class="field" id="user-perm-field">
          <label>模块权限（普通用户）</label>
          <div class="perm-groups" id="user-perm-groups">${permissionGroupsHtml(editing ? (user.permissions || []) : S.defaultPerms)}</div>
          <div class="perm-actions"><button type="button" class="btn btn-ghost btn-sm" id="user-perm-all">全选</button><button type="button" class="btn btn-ghost btn-sm" id="user-perm-none">清空</button></div>
        </div>
        ${editing ? `<div class="field"><label class="checkbox"><input type="checkbox" id="user-enabled" ${user.disabled ? '' : 'checked'} ${self ? 'disabled' : ''}/> 启用该账号</label></div>
        <div class="field"><label>重置密码（留空不修改）</label><input id="user-new-password" type="password" autocomplete="new-password" placeholder="至少 8 位" /></div>` : ''}
        ${self ? '<div class="notice">当前登录账号的角色与启用状态不能在用户管理中修改，请使用“改密”功能修改自己的密码。</div>' : ''}`,
      footer: `<button class="btn" id="user-cancel" type="button">取消</button><button class="btn btn-primary" id="user-save" type="button">${editing ? '保存修改' : '创建用户'}</button>`,
      onMount(root) {
        root.querySelector('#user-cancel').onclick = () => closeModal();
        const roleSel = root.querySelector('#user-role');
        const permField = root.querySelector('#user-perm-field');
        const syncRolePerms = () => {
          const admin = roleSel && roleSel.value === 'admin';
          if (permField) permField.classList.toggle('perm-hidden', admin);
        };
        if (roleSel) { roleSel.onchange = syncRolePerms; syncRolePerms(); }
        const allBtn = root.querySelector('#user-perm-all');
        const noneBtn = root.querySelector('#user-perm-none');
        if (allBtn) allBtn.onclick = () => root.querySelectorAll('input[name="user-perm"]').forEach(cb => { cb.checked = true; });
        if (noneBtn) noneBtn.onclick = () => root.querySelectorAll('input[name="user-perm"]').forEach(cb => { cb.checked = false; });
        const save = root.querySelector('#user-save');
        save.onclick = async () => {
          const username = editing ? user.username : root.querySelector('#user-name').value.trim();
          const role = root.querySelector('#user-role').value;
          if (!editing && !username) { toast('请输入用户名', 'info'); return; }
          const permissions = Array.from(root.querySelectorAll('input[name="user-perm"]:checked')).map(cb => cb.value);
          const body = {};
          if (!editing) {
            const password = root.querySelector('#user-password').value;
            if (password.length < 8) { toast('初始密码至少 8 位', 'error'); return; }
            body.username = username; body.password = password; body.role = role; if (role === 'user') body.permissions = permissions;
          } else {
            if (!self) {
              body.role = role;
              body.disabled = !root.querySelector('#user-enabled').checked;
              if (role === 'user') body.permissions = permissions;
            }
            const np = root.querySelector('#user-new-password').value;
            if (np) {
              if (np.length < 8) { toast('新密码至少 8 位', 'error'); return; }
              body.new_password = np;
            }
            if (self && !Object.keys(body).length) { closeModal(); return; }
          }
          save.disabled = true; save.innerHTML = '<span class="spinner"></span>保存中';
          try {
            if (editing) {
              await api('/api/users/' + encodeURIComponent(username), { method: 'PUT', body });
              toast('用户已更新', 'success');
            } else {
              await api('/api/users', { method: 'POST', body });
              toast('用户已创建', 'success');
            }
            closeModal();
            await loadUsers();
          } catch (err) {
            save.disabled = false; save.textContent = editing ? '保存修改' : '创建用户';
            toast(err.message || String(err), 'error');
          }
        };
      },
    });
  }

  App.pages.users = async function (view) {
    view.innerHTML = `
      <div class="page-head">
        <div><h2>用户管理</h2><p class="page-desc">管理登录账号与角色权限：管理员可配置系统与用户，普通用户可使用测评工作台。</p></div>
        <div class="page-actions"><button class="btn btn-primary" id="users-add" type="button">+ 新建用户</button></div>
      </div>
      <div class="card users-card">
        <div class="card-head"><div><div class="card-title">系统账号</div><div class="card-sub" id="users-count"></div></div></div>
        <div class="card-body" id="users-body"><div class="empty"><span class="spinner lg"></span></div></div>
      </div>`;
    view.querySelector('#users-add').onclick = () => openUserModal(null);
    await loadUsers();
  };
})();
