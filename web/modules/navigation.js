export function createNavigation({
  getSession,
  getDeviceOwner
}) {
  const $ = id => document.getElementById(id);
  let currentPanel = 'login-view';
  const panelParents = {
    'totp-setup-dialog': 'security-dialog',
    'recovery-dialog': 'security-dialog',
    'purge-dialog': 'key-policy-dialog'
  };
  const panelNav = {
    'accounts-dialog': 'accounts',
    'settings-dialog': 'settings',
    'key-policy-dialog': 'key-policy',
    'purge-dialog': 'key-policy',
    'addresses-dialog': 'change-addresses',
    'transfer-dialog': 'transfer',
    'audit-dialog': 'audit',
    'password-dialog': 'own-password',
    'security-dialog': 'security',
    'totp-setup-dialog': 'security',
    'recovery-dialog': 'security'
  };

  function hidePanel(id) {
    const panel = $(id);
    if (!panel || panel.hidden) return;
    panel.hidden = true;
    panel.dispatchEvent(new Event('close'));
  }

  function openPanel(id) {
    if (!getSession().csrf || !getSession().account) return;
    const panel = $(id);
    if (panel.tagName === 'DIALOG') {
      panel.querySelector('.dialog-status')?.remove();
      panel.showModal();
      panel.scrollTop = 0;
      return;
    }
    if (id !== currentPanel) {
      hidePanel(currentPanel);
      currentPanel = id;
    }
    $(id).hidden = false;
    $('navigation').hidden = false;
    const selected = panelNav[id] || (getDeviceOwner() && getDeviceOwner() !== getSession().account.accountId ? 'accounts' : 'my-devices');
    for (const b of $('navigation').querySelectorAll('button')) {
      if (b.id === selected) b.setAttribute('aria-current', 'page');
      else b.removeAttribute('aria-current');
    }
    window.scrollTo(0, 0);
  }

  function closePanel(id) {
    const panel = $(id);
    if (panel.tagName === 'DIALOG') {
      if (panel.open) {
        panel.close();
        panel.dispatchEvent(new Event('dismiss'));
      }
      return;
    }
    if (panel.hidden) return;
    hidePanel(id);
    if (!getSession().csrf || !getSession().account) return;
    openPanel(panelParents[id] || 'dashboard');
  }

  function reset() {
    for (const popup of document.querySelectorAll('dialog.popup[open]')) closePanel(popup.id);
    for (const panel of document.querySelectorAll('.panel')) hidePanel(panel.id);
    currentPanel = 'login-view';
    $('navigation').hidden = true;
  }
  return {
    openPanel,
    closePanel,
    hidePanel,
    reset,
    get currentPanel() {
      return currentPanel;
    }
  };
}

export function initMobileMenu() {
  const menu = document.getElementById('mobile-menu');
  const toggle = document.getElementById('menu-toggle');
  const nav = document.getElementById('navigation');
  const identity = document.getElementById('signed-in-as');
  const logout = document.getElementById('logout');
  const theme = document.getElementById('theme');
  const workspace = document.getElementById('workspace');
  const mobile = window.matchMedia('(max-width: 900px)');

  function close() {
    if (menu.open) menu.close();
  }

  // Move the existing controls so role visibility and event handlers stay in sync.
  function layout() {
    close();
    if (mobile.matches) {
      menu.append(identity, nav, logout);
    } else {
      workspace.before(nav);
      document.getElementById('language').before(identity);
      theme.after(logout);
    }
  }

  mobile.addEventListener('change', layout);
  layout();
  toggle.addEventListener('click', () => {
    menu.showModal();
    menu.scrollTop = 0;
    toggle.setAttribute('aria-expanded', 'true');
  });
  menu.addEventListener('close', () => toggle.setAttribute('aria-expanded', 'false'));
  menu.addEventListener('click', event => {
    if (event.target === menu && event.clientX >= menu.getBoundingClientRect().right) close();
  });
  document.getElementById('menu-close').addEventListener('click', close);
  nav.addEventListener('click', event => {
    if (event.target.closest('button')) close();
  }, true);
  logout.addEventListener('click', close);
  return {
    close
  };
}
