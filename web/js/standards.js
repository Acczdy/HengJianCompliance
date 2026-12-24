/* Standards library and record detail/edit modals (shared with assess page) */
(function () {
  const SS = App.state.std;
  let lastStdId = null;

  function pageEls() {
    return {
      list: document.getElementById('std-list'),
      detail: document.getElementById('std-detail'),
      filter: document.getElementById('ind-filter'),
    };
  }

  async function loadStandards() {
    const data = await api('/api/standards');
    App.state.standards = data.standards || [];
    SS.listPage = 1;
    SS.indPage = 1;
    if (SS.selectedId && !App.state.standards.some(s => s.id === SS.selectedId)) {
      SS.selectedId = null; SS.standard = null; SS.records = {};
    }
    if (!SS.selectedId && App.state.standards.length) SS.selectedId = App.state.standards[0].id;
    renderList();
    if (SS.selectedId) await loadStandard(SS.selectedId, false);
    else { SS.standard = null; renderDetail(); }
  }

  async function loadStandard(id, render = true) {
    if (lastStdId !== id) SS.indPage = 1;
    lastStdId = id;
    SS.selectedId = id;
    renderList();
    try {
      const [stData, recData] = await Promise.all([
        api('/api/standards/' + encodeURIComponent(id)),
        api('/api/records?standard_id=' + encodeURIComponent(id)),
      ]);
      SS.standard = stData.standard;
      const map = {};
      for (const r of (recData.records || [])) map[r.indicator_id] = r;
      SS.records = map;
      if (render) renderDetail();
      else renderDetail();
    } catch (err) {
      toast(err.message, 'error');
      SS.standard = null; SS.records = {};
      renderDetail();
    }
  }

  function renderList() {
    const el = pageEls().list;
    if (!el) return;
    const all = App.state.standards || [];
    const filteredList = SS.typeFilter ? all.filter(s => standardTypeOf(s) === SS.typeFilter) : all;
    if (!all.length) {
      el.innerHTML = `<div class="empty" style="padding:28px 12px"><p>还没有标准文件<br/>点击右上方“上传标准”开始</p></div>`;
      return;
    }
    if (!filteredList.length) {
      el.innerHTML = `<div class="empty" style="padding:28px 12px"><p>该类型下暂无标准<br/>可切换类型或上传新标准</p></div>`;
      return;
    }
    const listInfo = pageMeta(filteredList.length, SS.listPage, SS.listSize);
    SS.listPage = listInfo.page;
    const pageList = pageSlice(filteredList, listInfo.page, listInfo.size);
    const listPager = pagerHtml(listInfo.page, listInfo.pages, listInfo.total, listInfo.size);
    el.innerHTML = pageList.map(s => {
      const active = s.id === SS.selectedId ? 'active' : '';
      const builtin = !!s.builtin;
      const delBtn = (builtin || !App.hasPerm('standards_manage')) ? '' : `<button class="btn btn-ghost btn-sm btn-icon std-del" data-del="${esc(s.id)}" data-perm="standards_manage" title="删除标准">×</button>`;
      const meta = [`${fmtNum(s.chars)} 字`, `${s.indicator_count || 0} 项指标`];
      if (builtin) {
        if (s.version) meta.push(`版本 ${esc(s.version)}`);
      } else {
        meta.push(fmtDate(s.created_at));
      }
      return `<div class="std-item ${active}" data-id="${esc(s.id)}">
        <div class="std-item-top">
          <div class="std-name">${esc(s.name || s.filename)} ${standardTypeBadge(s)}${builtin ? ' <span class="badge badge-blue builtin-badge">内置</span>' : ''}</div>
          ${delBtn}
        </div>
        <div class="std-item-meta">
          ${meta.map(x => `<span>${x}</span>`).join('')}
        </div>
      </div>`;
    }).join('') + (listPager ? `<div id="std-list-pager" style="margin-top:6px">${listPager}</div>` : '');
    el.querySelectorAll('.std-item').forEach(item => {
      item.onclick = e => {
        if (e.target.closest('.std-del')) return;
        if (item.dataset.id === SS.selectedId) return;
        loadStandard(item.dataset.id);
      };
    });
    el.querySelectorAll('.std-del').forEach(btn => {
      btn.onclick = async e => {
        e.stopPropagation();
        await removeStandard(btn.dataset.del);
      };
    });
    const listPagerEl = el.querySelector('#std-list-pager');
    if (listPagerEl) {
      bindPager(listPagerEl, {
        page: listInfo.page,
        pages: listInfo.pages,
        total: listInfo.total,
        size: listInfo.size,
        onChange: page => { SS.listPage = page; renderList(); },
        onSize: size => { SS.listSize = size; SS.listPage = 1; renderList(); },
      });
    }
  }

  async function removeStandard(id) {
    const std = App.state.standards.find(s => s.id === id);
    if (std && std.builtin) { toast('内置标准为只读，无法删除', 'info'); return; }
    const ok = await confirmDialog('删除标准', `确定删除“${std ? std.name : id}”及其全部指标和测评记录吗？此操作不可恢复。`, '删除');
    if (!ok) return;
    try {
      await api('/api/standards/' + encodeURIComponent(id), { method: 'DELETE' });
      toast('标准已删除', 'success');
      if (SS.selectedId === id) { SS.selectedId = null; SS.standard = null; SS.records = {}; }
      await loadStandards();
      App.refreshStatus();
    } catch (err) { toast(err.message, 'error'); }
  }

  function renderDetail() {
    const el = pageEls().detail;
    if (!el) return;
    if (!SS.standard) {
      el.innerHTML = `<div class="card"><div class="empty"><div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg></div><h3>请选择或上传一个标准</h3><p>上传标准文件后，可以使用 AI 解析或规则解析抽取测评指标，再逐项生成测评记录。</p></div></div>`;
      return;
    }
    const st = SS.standard;
    const builtin = !!st.builtin;
    const extracting = SS.extracting;
    const indicators = st.indicators || [];
    const recs = SS.records || {};
    const evaluated = Object.keys(recs).length;
    const q = (SS.filter || '').trim().toLowerCase();
    const filtered = q ? indicators.filter(i => (i.clause + ' ' + i.title + ' ' + i.requirement + ' ' + (i.category || '')).toLowerCase().includes(q)) : indicators;
    const indInfo = pageMeta(filtered.length, SS.indPage, SS.indSize);
    SS.indPage = indInfo.page;
    const pageIndicators = pageSlice(filtered, indInfo.page, indInfo.size);
    const indPager = pagerHtml(indInfo.page, indInfo.pages, indInfo.total, indInfo.size);
    const rows = pageIndicators.map(ind => {
      const rec = recs[ind.id];
      const method = [ind.test_method, ind.evidence_required].filter(Boolean).join(' · ') || '—';
      const actions = [
        rec ? `<button class="btn btn-ghost btn-sm" data-act="view" data-id="${esc(ind.id)}">查看记录</button>` : '',
        `<button class="btn btn-ghost btn-sm" data-act="gen" data-id="${esc(ind.id)}" ${SS.generatingId === ind.id ? 'disabled' : ''}>${SS.generatingId === ind.id ? '<span class="spinner"></span>生成中' : (rec ? '重新生成' : '生成记录')}</button>`,
        builtin ? '' : App.hasPerm('standards_manage') ? `<button class="btn btn-ghost btn-sm" data-act="edit" data-id="${esc(ind.id)}" data-perm="standards_manage">编辑</button>` : '',
        (builtin || !App.hasPerm('standards_manage')) ? '' : `<button class="btn btn-ghost btn-sm danger-text" data-act="del" data-id="${esc(ind.id)}" data-perm="standards_manage">删除</button>`,
      ].join('');
      return `<tr>
        <td class="ind-clause">${esc(ind.clause || '—')}</td>
        <td><div class="cell-title">${esc(ind.title || '未命名指标')}</div><div class="cell-sub">${esc(ind.category || '')}${ind.level ? ' · ' + esc(ind.level) : ''}</div></td>
        <td><div class="ind-req clamp-3" title="${esc(ind.requirement)}">${esc(ind.requirement)}</div></td>
        <td><div class="clamp-3" style="max-width:220px" title="${esc(method)}">${esc(method)}</div></td>
        <td>${sourceBadge(ind.source)}</td>
        <td class="conclusion-cell">${rec ? conclusionBadge(rec.conclusion) : '<span class="badge badge-gray">未评估</span>'}</td>
        <td><div class="table-actions">${actions}</div></td>
      </tr>`;
    }).join('');

    const metaHtml = [];
    metaHtml.push(standardTypeBadge(st));
    if (builtin) metaHtml.push('<span class="badge badge-blue builtin-badge">内置</span>');
    if (st.description) metaHtml.push(`<span>${esc(st.description)}</span>`);
    if (st.source) metaHtml.push(`<span>来源：${esc(st.source)}</span>`);
    if (st.version) metaHtml.push(`<span>版本：${esc(st.version)}</span>`);
    if (st.filename && !builtin) metaHtml.push(`<span>文件：${esc(st.filename)}</span>`);
    if (st.chars) metaHtml.push(`<span>${fmtNum(st.chars)} 字</span>`);
    metaHtml.push(`<span>${indicators.length} 项指标</span><span>已评估 ${evaluated} 项</span>`);
    if (!builtin && st.created_at) metaHtml.push(`<span>上传于 ${fmtDate(st.created_at)}</span>`);

    const editActions = builtin ? '' : `
          <button class="btn btn-primary btn-sm" id="std-ai" data-perm="standards_manage" ${extracting ? 'disabled' : ''}>${extracting ? '<span class="spinner"></span>解析中' : 'AI 解析指标'}</button>
          <button class="btn btn-sm" id="std-rule" data-perm="standards_manage" ${extracting ? 'disabled' : ''}>规则解析</button>
          <button class="btn btn-sm" id="std-add" data-perm="standards_manage">+ 添加指标</button>
          <button class="btn btn-danger btn-sm" id="std-del" data-perm="standards_manage">删除标准</button>`;

    el.innerHTML = `<div class="card">
      <div class="card-head">
        <div>
          <div class="std-detail-head">
            <h3>${esc(st.name || st.filename)}</h3>
            <div class="tag-row">${extracting ? '<span class="badge badge-blue"><span class="spinner" style="width:11px;height:11px"></span> 解析中…</span>' : ''}</div>
          </div>
          <div class="std-meta">
            ${metaHtml.join('')}
          </div>
        </div>
        <div class="page-actions">${editActions}
          <button class="btn btn-sm" id="std-template">记录模板</button>
        </div>
      </div>
      ${indicators.length ? `
      <div class="ind-toolbar">
        <input class="search" id="ind-filter" type="text" placeholder="搜索条款、指标名称或要求原文" value="${esc(SS.filter || '')}" />
        <span class="hint">${q ? `匹配 ${filtered.length} 项；` : ''}结论：符合 ${countRec(recs, '符合')} / 部分符合 ${countRec(recs, '部分符合')} / 不符合 ${countRec(recs, '不符合')} / 不适用 ${countRec(recs, '不适用')}</span>
        <span class="spacer"></span>
        <button class="btn btn-primary btn-sm" id="std-assess-all">前往生成全部记录</button>
      </div>
      <div class="card-body tight"><div class="table-wrap"><table class="ind-table">
        <thead><tr><th>条款</th><th>指标</th><th>要求原文</th><th>测评方法 / 证据</th><th>来源</th><th>结论</th><th>操作</th></tr></thead>
        <tbody>${rows || `<tr><td colspan="7"><div class="empty" style="padding:24px">没有匹配的指标</div></td></tr>`}</tbody>
      </table></div>${indPager ? `<div id="std-ind-pager">${indPager}</div>` : ''}</div>` : `${builtin ? `
      <div class="empty">
        <div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 3l2.2 4.6L19 9l-3.5 3.4.8 4.9L12 15l-4.3 2.3.8-4.9L5 9l4.8-1.4z"/></svg></div>
        <h3>该内置标准暂无指标</h3>
        <p>内置标准为只读内容，不能解析、添加或修改指标。可以在“智能对话”或“测评记录”页依据该标准生成测评记录，也可以先查看测评记录模板了解格式。</p>
        <div class="flex gap-8" style="justify-content:center"><button class="btn btn-primary" id="empty-template">查看记录模板</button></div>
      </div>` : `
      <div class="empty">
        <div class="empty-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 3l2.2 4.6L19 9l-3.5 3.4.8 4.9L12 15l-4.3 2.3.8-4.9L5 9l4.8-1.4z"/></svg></div>
        <h3>尚未解析测评指标</h3>
        <p>可以点击“AI 解析指标”抽取可测评条款，或使用“规则解析”按条款编号快速提取。解析后可以手工补充和修正。</p>
        <div class="flex gap-8" style="justify-content:center" data-perm="standards_manage"><button class="btn btn-primary" id="empty-ai">AI 解析指标</button><button class="btn" id="empty-rule">规则解析</button><button class="btn" id="empty-add">手动添加指标</button></div>
      </div>`}`}
    </div>`;

    const aiBtn = document.getElementById('std-ai') || document.getElementById('empty-ai');
    const ruleBtn = document.getElementById('std-rule') || document.getElementById('empty-rule');
    if (aiBtn) aiBtn.onclick = () => runExtract('ai');
    if (ruleBtn) ruleBtn.onclick = () => runExtract('rule');
    const addBtn = document.getElementById('std-add') || document.getElementById('empty-add');
    if (addBtn) addBtn.onclick = () => openIndicatorModal(null);
    const delBtn = document.getElementById('std-del');
    if (delBtn) delBtn.onclick = () => removeStandard(st.id);
    const tplBtn = document.getElementById('std-template') || document.getElementById('empty-template');
    if (tplBtn) tplBtn.onclick = () => { if (App.openAssessmentTemplateModal) App.openAssessmentTemplateModal(); };
    const filter = document.getElementById('ind-filter');
    if (filter) {
      let timer = null;
      filter.oninput = () => {
        SS.filter = filter.value;
        SS.indPage = 1;
        clearTimeout(timer);
        timer = setTimeout(() => {
          const pos = filter.selectionStart;
          renderDetail();
          const f = document.getElementById('ind-filter');
          if (f) { f.focus(); try { f.setSelectionRange(pos, pos); } catch (e) { } }
        }, 180);
      };
    }
    const indPagerEl = document.getElementById('std-ind-pager');
    if (indPagerEl) {
      bindPager(indPagerEl, {
        page: indInfo.page,
        pages: indInfo.pages,
        total: indInfo.total,
        size: indInfo.size,
        onChange: page => { SS.indPage = page; renderDetail(); },
        onSize: size => { SS.indSize = size; SS.indPage = 1; renderDetail(); },
      });
    }
    const assessAll = document.getElementById('std-assess-all');
    if (assessAll) assessAll.onclick = () => {
      App.state.assess.standardId = st.id;
      location.hash = '#/assess';
    };
    el.querySelectorAll('[data-act]').forEach(btn => {
      btn.onclick = () => handleRowAction(btn.dataset.act, btn.dataset.id);
    });
  }

  function countRec(recs, c) { return Object.values(recs).filter(r => r.conclusion === c).length; }

  async function runExtract(mode) {
    if (!SS.standard || SS.extracting) return;
    const st = SS.standard;
    if (st.builtin) { toast('内置标准为只读，无法重新解析指标', 'info'); return; }
    if ((st.indicators || []).length) {
      const ok = await confirmDialog('重新解析指标', '重新解析会覆盖当前指标体系；条款未变化且保持原 ID 的记录会保留关联。确定继续吗？', '开始解析', false);
      if (!ok) return;
    }
    SS.extracting = true;
    renderDetail();
    try {
      const data = await api(`/api/standards/${encodeURIComponent(st.id)}/extract`, { method: 'POST', body: { mode } });
      toast(`解析完成，共 ${data.count} 项指标${data.warning ? '（' + data.warning + '）' : ''}`, data.warning ? 'info' : 'success', 5200);
      SS.filter = '';
      SS.indPage = 1;
      await loadStandards();
      App.refreshStatus();
    } catch (err) {
      toast(err.message, 'error', 6000);
    } finally {
      SS.extracting = false;
      renderDetail();
    }
  }

  async function handleRowAction(act, indID) {
    const st = SS.standard;
    if (!st) return;
    const ind = (st.indicators || []).find(i => i.id === indID);
    if (!ind) return;
    if (act === 'view') {
      const rec = SS.records[indID];
      if (rec) openRecordModal(rec, async () => { await loadStandard(st.id); });
      return;
    }
    if ((act === 'edit' || act === 'del') && st.builtin) { toast('内置标准为只读，无法修改指标', 'info'); return; }
    if (act === 'edit') { openIndicatorModal(ind); return; }
    if (act === 'del') {
      const ok = await confirmDialog('删除指标', `确定删除指标“${ind.title || ind.clause}”吗？对应测评记录也会一并删除。`, '删除');
      if (!ok) return;
      try {
        await api(`/api/standards/${encodeURIComponent(st.id)}/indicators/${encodeURIComponent(indID)}`, { method: 'DELETE' });
        toast('指标已删除', 'success');
        await loadStandard(st.id);
        App.refreshStatus();
      } catch (err) { toast(err.message, 'error'); }
      return;
    }
    if (act === 'gen') {
      if (SS.generatingId) return;
      SS.generatingId = indID;
      renderDetail();
      try {
        const data = await api('/api/assess/generate', { method: 'POST', body: { standard_id: st.id, indicator_id: indID } });
        SS.records[indID] = data.record;
        toast(`已生成测评记录：${data.record.conclusion}`, 'success');
        SS.generatingId = null;
        renderDetail();
        App.refreshStatus();
        openRecordModal(data.record, async () => { await loadStandard(st.id); });
      } catch (err) {
        SS.generatingId = null;
        renderDetail();
        toast(err.message, 'error', 6000);
      }
    }
  }

  function openIndicatorModal(ind) {
    const st = SS.standard;
    if (!st || st.builtin) { toast('内置标准为只读，无法添加或编辑指标', 'info'); return; }
    const editing = !!ind;
    const v = ind || { clause: '', title: '', requirement: '', test_method: '', evidence_required: '', category: '', level: '', notes: '' };
    openModal({
      title: editing ? '编辑测评指标' : '添加测评指标',
      wide: true,
      html: `
        <div class="form-grid">
          <div class="field"><label>条款号</label><input id="ind-clause" type="text" value="${esc(v.clause || '')}" placeholder="如 8.1.4.1" /></div>
          <div class="field"><label>指标名称</label><input id="ind-title" type="text" value="${esc(v.title || '')}" placeholder="简短名称" /></div>
          <div class="field full"><label>要求原文 <span class="req">*</span></label><textarea id="ind-req" rows="5" placeholder="完整的标准要求原文">${esc(v.requirement || '')}</textarea></div>
          <div class="field"><label>测评方法</label><input id="ind-method" type="text" value="${esc(v.test_method || '')}" placeholder="文档查验、配置核查、访谈、工具测试…" /></div>
          <div class="field"><label>所需证据</label><input id="ind-evidence" type="text" value="${esc(v.evidence_required || '')}" placeholder="制度文件、审批记录、配置截图…" /></div>
          <div class="field"><label>类别 / 章节</label><input id="ind-category" type="text" value="${esc(v.category || '')}" /></div>
          <div class="field"><label>级别 / 适用范围</label><input id="ind-level" type="text" value="${esc(v.level || '')}" /></div>
          <div class="field full"><label>备注</label><input id="ind-notes" type="text" value="${esc(v.notes || '')}" /></div>
        </div>`,
      footer: `<button class="btn" id="ind-cancel">取消</button><button class="btn btn-primary" id="ind-save">${editing ? '保存修改' : '添加指标'}</button>`,
      onMount(root) {
        $('#ind-cancel', root).onclick = () => closeModal();
        $('#ind-save', root).onclick = async () => {
          const body = {
            clause: $('#ind-clause', root).value.trim(),
            title: $('#ind-title', root).value.trim(),
            requirement: $('#ind-req', root).value.trim(),
            test_method: $('#ind-method', root).value.trim(),
            evidence_required: $('#ind-evidence', root).value.trim(),
            category: $('#ind-category', root).value.trim(),
            level: $('#ind-level', root).value.trim(),
            notes: $('#ind-notes', root).value.trim(),
          };
          if (!body.requirement) { toast('要求原文不能为空', 'error'); return; }
          const btn = $('#ind-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            if (editing) {
              await api(`/api/standards/${encodeURIComponent(st.id)}/indicators/${encodeURIComponent(ind.id)}`, { method: 'PUT', body });
            } else {
              await api(`/api/standards/${encodeURIComponent(st.id)}/indicators`, { method: 'POST', body });
            }
            closeModal();
            toast(editing ? '指标已更新' : '指标已添加', 'success');
            await loadStandard(st.id);
            const list = await api('/api/standards');
            App.state.standards = list.standards || [];
            renderList();
            App.refreshStatus();
          } catch (err) {
            btn.disabled = false; btn.textContent = editing ? '保存修改' : '添加指标';
            toast(err.message, 'error');
          }
        };
      },
    });
  }

  async function uploadStandardFiles(files) {
    if (!files || !files.length) return;
    const file = files[0];
    const fd = new FormData();
    fd.append('file', file);
    const typeSel = document.getElementById('std-upload-type');
    fd.append('standard_type', (typeSel && typeSel.value) || '自定义标准');
    toast(`正在上传并解析 ${file.name}…`, 'info');
    try {
      const data = await api('/api/standards/upload', { method: 'POST', body: fd });
      toast('标准上传成功，可开始解析指标', 'success');
      SS.selectedId = data.standard.id;
      SS.listPage = 1;
      const list = await api('/api/standards');
      App.state.standards = list.standards || [];
      renderList();
      await loadStandard(data.standard.id);
      App.refreshStatus();
    } catch (err) { toast(err.message, 'error', 6000); }
  }

  App.pages.standards = async function (view) {
    view.innerHTML = `
      <div class="standards-page">
      <div class="page-head">
        <div><h2>标准库</h2><p class="page-desc">国家标准 · 行业标准 · 法律法规 · 自定义标准</p></div>
        <div class="page-actions">
          <select id="std-type-filter" title="按标准类型筛选" style="width:auto">
            <option value="">全部类型</option>
            <option value="国家标准">国家标准</option>
            <option value="行业标准">行业标准</option>
            <option value="法律法规">法律法规</option>
            <option value="自定义标准">自定义标准</option>
          </select>
          <select id="std-upload-type" title="上传标准类型" style="width:auto">
            <option value="国家标准">上传为：国家标准</option>
            <option value="行业标准">上传为：行业标准</option>
            <option value="法律法规">上传为：法律法规</option>
            <option value="自定义标准" selected>上传为：自定义标准</option>
          </select>
          <button class="btn" id="std-refresh">刷新</button>
          <button class="btn btn-primary" id="std-upload" data-perm="standards_manage">上传标准</button>
          <input id="std-file" type="file" accept=".pdf,.docx,.xlsx,.pptx,.txt,.md,.csv,.json,.html" class="hidden" />
        </div>
      </div>
      <div class="card evidence-upload" data-perm="standards_manage">
        <div class="card-body" style="padding:12px 14px">
          <div class="dropzone" id="std-drop">
            <div class="dz-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 16v3a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-3"/></svg></div>
            <div><strong>点击或拖拽上传标准文件</strong>（单个文件，最大 100MB）</div>
            <div class="dz-sub">支持 PDF、DOCX、XLSX、PPTX、TXT、MD、CSV、JSON、HTML；扫描版 PDF 需先 OCR</div>
          </div>
        </div>
      </div>
      <div class="standards-layout">
        <div class="std-list" id="std-list"></div>
        <div class="std-detail" id="std-detail"></div>
      </div>
      </div>`;
    const refreshBtn = $('#std-refresh', view);
    const uploadBtn = $('#std-upload', view);
    const fileInput = $('#std-file', view);
    refreshBtn.onclick = async () => { await loadStandards(); toast('已刷新', 'info', 1600); };
    const typeFilter = $('#std-type-filter', view);
    if (typeFilter) typeFilter.onchange = () => { SS.typeFilter = typeFilter.value; SS.listPage = 1; renderList(); };
    uploadBtn.onclick = () => fileInput.click();
    fileInput.onchange = () => { uploadStandardFiles(Array.from(fileInput.files)); fileInput.value = ''; };
    bindDropzone($('#std-drop', view), uploadStandardFiles);
    await loadStandards();
  };

  /* ---------------- Record modal (shared) ---------------- */
  function openRecordModal(rec, onChanged) {
    const evidenceHtml = (rec.evidence || []).length ? rec.evidence.map(e => `
      <div class="ev-card">
        <div class="ev-head">${e.ref ? `<span class="badge badge-blue">${esc(e.ref)}</span>` : ''}<span>${esc(e.source || '未注明来源')}</span><span class="muted" style="font-weight:400">${esc(e.location || '')}</span></div>
        <div class="ev-quote">${esc(e.quote || '')}</div>
        ${e.supports ? `<div class="ev-supports">支持测评点：${esc(e.supports)}</div>` : ''}
      </div>`).join('') : `<div class="hint">该记录没有证据引用。</div>`;
    const listHtml = (arr, cls) => arr && arr.length ? `<ul style="margin:4px 0;padding-left:20px">${arr.map(x => `<li>${esc(x)}</li>`).join('')}</ul>` : `<div class="hint">无</div>`;
    openModal({
      title: '测评记录详情',
      xl: true,
      html: `
        <div class="rec-head">
          <div><h3 class="rec-title">${esc(rec.clause || '')} ${esc(rec.indicator_title || '')}</h3>
          <div class="rec-sub">${rec.project_name ? '项目：' + esc(rec.project_name) + ' · ' : ''}${esc(rec.standard_name || '')} · 更新于 ${fmtDate(rec.updated_at)}${rec.model ? ' · 模型 ' + esc(rec.model) : ''}</div></div>
          <div class="tag-row">${conclusionBadge(rec.conclusion)} ${riskBadge(rec.risk_level)}${rec.confidence ? `<span class="badge badge-gray">置信度 ${(rec.confidence * 100).toFixed(0)}%</span>` : ''}</div>
        </div>
        <div class="rec-section"><h4>要求原文</h4><div class="rec-box">${esc(rec.requirement || '')}</div></div>
        <div class="rec-section"><h4>测评分析</h4><div class="rec-box">${esc(rec.analysis || '')}</div></div>
        <div class="rec-section"><h4>证据引用（${(rec.evidence || []).length}）</h4>${evidenceHtml}</div>
        <div class="grid-2">
          <div class="rec-section"><h4>存在问题</h4><div class="rec-box">${listHtml(rec.gaps)}</div></div>
          <div class="rec-section"><h4>整改建议</h4><div class="rec-box">${listHtml(rec.recommendations)}</div></div>
        </div>
        <div class="rec-section"><h4>测评记录正文</h4><div class="rec-box md" style="white-space:normal">${renderMarkdown(rec.record_text || '')}</div></div>`,
      footer: `<button class="btn btn-danger" id="rec-del">删除记录</button><span class="spacer"></span><button class="btn" id="rec-edit">编辑记录</button><button class="btn btn-primary" id="rec-close">关闭</button>`,
      onMount(root) {
        $('#rec-close', root).onclick = () => closeModal();
        $('#rec-edit', root).onclick = () => { closeModal(); openRecordEditModal(rec, async (updated) => { if (onChanged) await onChanged(updated); openRecordModal(updated, onChanged); }); };
        $('#rec-del', root).onclick = async () => {
          const ok = await confirmDialog('删除测评记录', '确定删除这条测评记录吗？', '删除');
          if (!ok) return;
          try {
            await api('/api/records/' + encodeURIComponent(rec.id), { method: 'DELETE' });
            toast('记录已删除', 'success');
            closeModal();
            if (onChanged) await onChanged();
            App.refreshStatus();
          } catch (err) { toast(err.message, 'error'); }
        };
      },
    });
  }

  function openRecordEditModal(rec, onSaved) {
    openModal({
      title: '编辑测评记录',
      xl: true,
      html: `
        <div class="form-grid">
          <div class="field"><label>测评结论</label><select id="re-conclusion">${['符合', '部分符合', '不符合', '不适用'].map(c => `<option value="${c}" ${rec.conclusion === c ? 'selected' : ''}>${c}</option>`).join('')}</select></div>
          <div class="field"><label>风险等级</label><select id="re-risk">${['高', '中', '低'].map(c => `<option value="${c}" ${rec.risk_level === c ? 'selected' : ''}>${c}</option>`).join('')}</select></div>
          <div class="field full"><label>测评分析</label><textarea id="re-analysis" rows="4">${esc(rec.analysis || '')}</textarea></div>
          <div class="field"><label>存在问题（每行一条）</label><textarea id="re-gaps" rows="4">${esc((rec.gaps || []).join('\n'))}</textarea></div>
          <div class="field"><label>整改建议（每行一条）</label><textarea id="re-recs" rows="4">${esc((rec.recommendations || []).join('\n'))}</textarea></div>
          <div class="field full"><label>测评记录正文</label><textarea id="re-text" rows="10">${esc(rec.record_text || '')}</textarea></div>
        </div>`,
      footer: `<button class="btn" id="re-cancel">取消</button><button class="btn btn-primary" id="re-save">保存修改</button>`,
      onMount(root) {
        $('#re-cancel', root).onclick = () => closeModal();
        $('#re-save', root).onclick = async () => {
          const btn = $('#re-save', root);
          btn.disabled = true; btn.innerHTML = '<span class="spinner"></span>保存中';
          try {
            const data = await api('/api/records/' + encodeURIComponent(rec.id), { method: 'PUT', body: {
              conclusion: $('#re-conclusion', root).value,
              risk_level: $('#re-risk', root).value,
              analysis: $('#re-analysis', root).value,
              gaps: $('#re-gaps', root).value.split(/\r?\n/).map(x => x.trim()).filter(Boolean),
              recommendations: $('#re-recs', root).value.split(/\r?\n/).map(x => x.trim()).filter(Boolean),
              record_text: $('#re-text', root).value,
            }});
            closeModal();
            toast('记录已更新', 'success');
            if (onSaved) await onSaved(data.record);
          } catch (err) {
            btn.disabled = false; btn.textContent = '保存修改';
            toast(err.message, 'error');
          }
        };
      },
    });
  }

  App.openRecordModal = openRecordModal;
  App.openRecordEditModal = openRecordEditModal;
})();
