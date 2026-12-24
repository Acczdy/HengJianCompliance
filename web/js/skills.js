/* Skills page: SKILL.md packages */
(function () {
  function skillTitle(s) {
    const m = String((s && s.instructions) || '').match(/^\s*#\s+(.+?)\s*$/m);
    return (m && m[1]) || (s && s.name) || '未命名技能';
  }

  function skillBody(s) {
    return String((s && s.instructions) || '').replace(/^\s*#\s+.+?\s*$/m, '').trim();
  }

  function sourceBadge(source) {
    return source === 'builtin'
      ? '<span class="badge badge-blue">内置</span>'
      : '<span class="badge badge-purple">自定义</span>';
  }

  async function loadSkills() {
    const data = await api('/api/skills');
    App.state.skills = data.skills || [];
    renderSkills();
  }

  function renderSkills() {
    const el = document.getElementById('skills-grid');
    if (!el) return;
    const skills = App.state.skills || [];
    const desc = document.getElementById('sk-page-desc');
    if (desc) desc.textContent = skills.length ? `共 ${skills.length} 个技能 · AI 会按任务自动加载匹配技能` : 'AI 会按任务自动加载匹配技能';
    if (!skills.length) {
      el.innerHTML = `<div class="card" style="grid-column:1/-1"><div class="empty"><h3>还没有技能</h3><p>新建技能后，AI 会在匹配任务时自动加载。</p></div></div>`;
      return;
    }
    el.innerHTML = skills.map(s => {
      const title = skillTitle(s);
      const mark = Array.from(title)[0] || '技';
      return `<article class="card skill-card">
        <div class="skill-card-head">
          <div class="skill-card-title">
            <span class="skill-mark">${esc(mark)}</span>
            <div class="skill-title-wrap">
              <div class="skill-name" title="${esc(title)}">${esc(title)}</div>
              <div class="skill-slug">${esc(s.name || '')}</div>
            </div>
          </div>
          ${sourceBadge(s.source)}
        </div>
        <div class="skill-desc">${esc(s.description || '')}</div>
        <div class="skill-card-foot">
          <button class="btn btn-sm" type="button" data-view="${esc(s.name)}">查看指令</button>
          <span class="spacer"></span>
          ${App.hasPerm('skills_manage') ? `<button class="btn btn-ghost btn-sm" type="button" data-edit="${esc(s.name)}" data-perm="skills_manage">编辑</button>` : ''}
          ${(s.source === 'builtin' || !App.hasPerm('skills_manage')) ? '' : `<button class="btn btn-ghost btn-sm danger-text" type="button" data-del="${esc(s.name)}" data-perm="skills_manage">删除</button>`}
        </div>
      </article>`;
    }).join('');
    el.querySelectorAll('[data-view]').forEach(btn => {
      btn.onclick = () => {
        const skill = (App.state.skills || []).find(x => x.name === btn.dataset.view);
        if (skill) openSkillViewer(skill);
      };
    });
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

  function openSkillViewer(skill) {
    const title = skillTitle(skill);
    const canEdit = App.hasPerm('skills_manage');
    openModal({
      title: '技能指令',
      wide: true,
      html: `
        <div class="skill-view-head">
          <div class="skill-view-title">${esc(title)}</div>
          <div class="skill-view-meta"><span class="mono">${esc(skill.name || '')}</span>${sourceBadge(skill.source)}</div>
          ${skill.description ? `<div class="skill-view-desc">${esc(skill.description)}</div>` : ''}
        </div>
        <div class="md skill-view-md">${renderMarkdown(skillBody(skill))}</div>`,
      footer: `${canEdit ? '<button class="btn" id="sk-view-edit" type="button">编辑</button>' : ''}<button class="btn btn-primary" id="sk-view-close" type="button">关闭</button>`,
      onMount(root) {
        $('#sk-view-close', root).onclick = () => closeModal();
        const editBtn = $('#sk-view-edit', root);
        if (editBtn) editBtn.onclick = () => { closeModal(); openSkillModal(skill); };
      },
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
        <div><h2>技能</h2><p class="page-desc" id="sk-page-desc">AI 会按任务自动加载匹配技能</p></div>
        <div class="page-actions">
          <button class="btn" id="sk-reload" data-perm="skills_manage">重新加载</button>
          <button class="btn btn-primary" id="sk-add" data-perm="skills_manage">+ 新建技能</button>
        </div>
      </div>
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
