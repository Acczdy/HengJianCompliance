/* Skills page: SKILL.md packages */
(function () {
  async function loadSkills() {
    const data = await api('/api/skills');
    App.state.skills = data.skills || [];
    renderSkills();
  }

  function renderSkills() {
    const el = document.getElementById('skills-grid');
    if (!el) return;
    const skills = App.state.skills || [];
    if (!skills.length) {
      el.innerHTML = `<div class="card" style="grid-column:1/-1"><div class="empty"><h3>还没有技能</h3><p>技能是 SKILL.md 形式的工作流程说明，模型会在任务匹配时通过 Skill 工具按需加载。</p></div></div>`;
      return;
    }
    el.innerHTML = skills.map(s => `
      <div class="card skill-card">
        <div class="skill-card-head">
          <div><div class="skill-name">${esc(s.name)}</div><div class="hint">${esc(s.dir || '')}</div></div>
          <span class="badge ${s.source === 'builtin' ? 'badge-blue' : 'badge-purple'}">${s.source === 'builtin' ? '内置' : '自定义'}</span>
        </div>
        <div class="skill-desc">${esc(s.description || '')}</div>
        <details class="skill-instr"><summary>查看技能指令（SKILL.md）</summary><div class="md" style="margin-top:6px">${renderMarkdown(s.instructions || '')}</div></details>
        <div class="doc-actions">
          <span class="spacer"></span>
          ${App.hasPerm('skills_manage') ? `<button class="btn btn-ghost btn-sm" data-edit="${esc(s.name)}" data-perm="skills_manage">编辑</button>` : ''}
          ${(s.source === 'builtin' || !App.hasPerm('skills_manage')) ? '' : `<button class="btn btn-ghost btn-sm danger-text" data-del="${esc(s.name)}" data-perm="skills_manage">删除</button>`}
        </div>
      </div>`).join('');
    el.querySelectorAll('[data-edit]').forEach(btn => {
      btn.onclick = () => {
        const skill = (App.state.skills || []).find(x => x.name === btn.dataset.edit);
        if (skill) openSkillModal(skill);
      };
    });
    el.querySelectorAll('[data-del]').forEach(btn => {
      btn.onclick = async () => {
        const name = btn.dataset.del;
        const ok = await confirmDialog('删除技能', `确定删除自定义技能“${name}”吗？`, '删除');
        if (!ok) return;
        try {
          await api('/api/skills?name=' + encodeURIComponent(name), { method: 'DELETE' });
          toast('技能已删除', 'success');
          await loadSkills();
          App.refreshStatus();
        } catch (err) { toast(err.message, 'error'); }
      };
    });
  }

  function openSkillModal(existing) {
    const editing = !!existing;
    openModal({
      title: editing ? '编辑技能' : '新建技能',
      wide: true,
      html: `
        <div class="notice" style="margin-bottom:12px">技能本质是 <span class="code-inline">SKILL.md</span>：模型在任务匹配 description 时调用 Skill 工具加载指令。${editing ? '编辑内置技能会保存为本地覆盖版本，原始内置技能不受影响。' : ''}</div>
        <div class="field"><label>技能名称 <span class="req">*</span></label><input id="sk-name" type="text" value="${esc(editing ? existing.name : '')}" ${editing ? 'disabled' : ''} placeholder="例如：bank-data-security-assessment" /></div>
        <div class="field"><label>描述（何时使用）<span class="req">*</span></label><input id="sk-desc" type="text" value="${esc(editing ? (existing.description || '') : '')}" placeholder="当用户要求对银行数据安全指标进行测评时使用…" /></div>
        <div class="field"><label>技能指令（Markdown）<span class="req">*</span></label><textarea id="sk-instr" rows="14" placeholder="# 工作流程&#10;1. ...&#10;2. ...">${esc(editing ? (existing.instructions || '') : '')}</textarea></div>`,
      footer: `<button class="btn" id="sk-cancel">取消</button><button class="btn btn-primary" id="sk-save">${editing ? '保存修改' : '创建技能'}</button>`,
      onMount(root) {
        $('#sk-cancel', root).onclick = () => closeModal();
        $('#sk-save', root).onclick = async () => {
          const body = {
            name: editing ? existing.name : $('#sk-name', root).value.trim(),
            description: $('#sk-desc', root).value.trim(),
            instructions: $('#sk-instr', root).value.trim(),
          };
          if (!body.name || !body.instructions) { toast('技能名称和指令不能为空', 'error'); return; }
          const btn = $('#sk-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            if (editing) {
              await api('/api/skills?name=' + encodeURIComponent(existing.name), { method: 'PUT', body });
              toast('技能已更新，新会话将自动加载', 'success');
            } else {
              await api('/api/skills', { method: 'POST', body });
              toast('技能已创建，新会话将自动加载', 'success');
            }
            closeModal();
            await loadSkills();
            App.refreshStatus();
          } catch (err) {
            btn.disabled = false; btn.textContent = editing ? '保存修改' : '创建技能';
            toast(err.message, 'error');
          }
        };
      },
    });
  }

  App.pages.skills = async function (view) {
    view.innerHTML = `
      <div class="page-head">
        <div><h2>技能</h2><p class="page-desc">SKILL.md 技能包，按需加载。</p></div>
        <div class="page-actions">
          <button class="btn" id="sk-reload" data-perm="skills_manage">重新加载</button>
          <button class="btn btn-primary" id="sk-add" data-perm="skills_manage">+ 新建技能</button>
        </div>
      </div>
      <div class="notice" style="margin-bottom:14px">内置技能位于 <span class="code-inline">skills/</span> 目录，可在项目中直接编辑；自定义技能保存在数据目录的 <span class="code-inline">skills/</span> 下。修改技能会重置当前活跃会话（历史记录保留）。</div>
      <div class="card-grid" id="skills-grid"></div>`;
    $('#sk-add', view).onclick = () => openSkillModal(null);
    $('#sk-reload', view).onclick = async () => {
      try {
        await api('/api/skills/reload', { method: 'POST' });
        await loadSkills();
        toast('技能已重新加载', 'success');
      } catch (err) { toast(err.message, 'error'); }
    };
    await loadSkills();
  };
})();
