/* Assessment record template modal (shared by chat / standards / assess) */
(function () {
  let opening = false;

  async function copyToClipboard(text) {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (e) { /* fall through to textarea fallback */ }
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.top = '-1000px';
      ta.style.left = '-1000px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      ta.remove();
      return ok;
    } catch (e) {
      return false;
    }
  }

  App.openAssessmentTemplateModal = async function () {
    if (opening) return;
    opening = true;
    try {
      const data = await api('/api/templates/assessment-record');
      const content = data && data.content != null ? String(data.content) : '';
      let rendered = '';
      try { rendered = content ? renderMarkdown(content) : ''; } catch (e) { rendered = ''; }
      const meta = [];
      if (data && data.name) meta.push(`<span>模板：${esc(data.name)}</span>`);
      if (data && data.format) meta.push(`<span class="badge badge-gray">${esc(String(data.format).toUpperCase())}</span>`);
      if (data && data.title) meta.push(`<span>${esc(data.title)}</span>`);
      const preview = rendered
        ? `<div class="template-preview md">${rendered}</div>`
        : `<div class="template-preview"><pre>${esc(content || '（模板内容为空）')}</pre></div>`;
      openModal({
        title: '测评记录模板',
        xl: true,
        html: `
          <div class="template-meta">${meta.join('')}</div>
          ${preview}`,
        footer: `<button class="btn" id="tpl-copy">复制 Markdown</button><span class="spacer"></span><button class="btn btn-primary" id="tpl-close">关闭</button>`,
        onMount(root) {
          $('#tpl-close', root).onclick = () => closeModal();
          $('#tpl-copy', root).onclick = async () => {
            const ok = await copyToClipboard(content);
            if (ok) toast('模板 Markdown 已复制', 'success');
            else toast('复制失败，请手动选择模板内容复制', 'error');
          };
        },
      });
    } catch (err) {
      toast(err.message || String(err), 'error', 6500);
    } finally {
      opening = false;
    }
  };
})();
