(function () {
  async function init() {
    if (App.ensureAuth && !(await App.ensureAuth())) return;
    if (App.bindAuthUser) App.bindAuthUser();
    const menu = document.getElementById('menu-toggle');
    if (menu) {
      menu.onclick = () => {
        const sb = document.querySelector('.sidebar');
        if (sb) sb.classList.toggle('open');
      };
    }
    if (!location.hash || location.hash === '#' || location.hash === '#/') {
      location.hash = '#/dashboard';
    } else {
      App.route();
    }
    updateStatus();
    setInterval(() => {
      if (document.visibilityState === 'visible') updateStatus();
    }, 45000);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
