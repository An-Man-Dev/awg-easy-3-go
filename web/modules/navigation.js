export function createNavigation({
  getSession,
  getDeviceOwner
}) {
  const $ = id => document.getElementById(id);
  let currentPanel = 'login-view';
  const panelParents = {
    'account-edit-dialog': 'accounts-dialog',
    'account-delete-dialog': 'accounts-dialog',
    'admin-totp-dialog': 'accounts-dialog',
    'totp-setup-dialog': 'security-dialog',
    'recovery-dialog': 'security-dialog',
    'purge-dialog': 'key-policy-dialog'
  };
  const panelNav = {
    'accounts-dialog': 'accounts',
    'account-edit-dialog': 'accounts',
    'account-delete-dialog': 'accounts',
    'admin-totp-dialog': 'accounts',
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
    if ($(id).hidden) return;
    hidePanel(id);
    if (!getSession().csrf || !getSession().account) return;
    openPanel(panelParents[id] || 'dashboard');
  }

  function reset() {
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
