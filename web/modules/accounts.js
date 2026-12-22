export function createAccounts({
  api,
  getSession,
  getAccounts,
  setAccounts,
  accountDevices,
  openAdminTOTP,
  signedOut,
  load,
  ui
}) {
  const $ = id => document.getElementById(id);
  const {
    busy,
    notify,
    openPanel,
    closePanel,
    textElement,
    button
  } = ui;
  let editingAccount = null,
    deletingAccount = null;
  async function openAccounts() {
    setAccounts(await api('/accounts'));
    $('audit').hidden = getSession().account.role !== 'superadmin';
    $('account-list').replaceChildren(...getAccounts().map(a => {
      const row = textElement('article', '', 'account-row account-card');
      const info = textElement('div', '', 'account-info');
      row.dataset.id = a.id;
      const heading = textElement('div', '', 'account-heading');
      heading.append(textElement('h3', a.login), textElement('span', `${a.role} · ${a.active ? 'Active' : a.enabled ? 'Blocked by administrator' : 'Blocked'} · Two-factor: ${a.totpEnabled ? 'Enabled' : 'Off'} · Devices: ${a.deviceCount}/${a.role === 'superadmin' ? '∞' : a.deviceLimit}`, 'small muted'));
      info.append(heading);
      if (a.managerId) info.append(textElement('p', `Managed by ${getAccounts().find(m => m.id === a.managerId)?.login || a.managerId}`, 'small muted'));
      const actions = textElement('div', '', 'actions');
      actions.append(button('Devices', () => accountDevices(a), 'primary'), button('Edit', () => editAccount(a)));
      if (a.id !== getSession().account.accountId && a.role !== 'superadmin') actions.append(button('Delete', () => {
        deletingAccount = a;
        $('account-delete-confirm').checked = false;
        $('account-delete-name').textContent = `Delete “${a.login}”?`;
        closePanel('accounts-dialog');
        openPanel('account-delete-dialog');
        notify('');
      }, 'quiet danger-text'));
      actions.append(button('Sign out sessions', async () => {
        await api(`/accounts/${a.id}/sessions`, 'DELETE');
        if (a.id === getSession().account.accountId) signedOut();
        notify('Account sessions signed out.');
      }));
      if (a.totpEnabled && a.id !== getSession().account.accountId) actions.append(button('Reset two-factor', () => openAdminTOTP(a), 'quiet danger-text'));
      if (a.note) info.append(textElement('p', a.note, 'account-note muted'));
      row.append(info, actions);
      return row;
    }));
    if ($('accounts-dialog').hidden) openPanel('accounts-dialog');
    notify('');
  }

  function accountFields() {
    const user = $('account-role').value === 'user';
    const unlimited = $('account-role').value === 'superadmin';
    $('account-quota-field').hidden = unlimited;
    $('account-quota').disabled = unlimited || getSession().account.role !== 'superadmin';
    $('account-manager-field').hidden = !user || getSession().account.role === 'admin';
    $('account-manager').required = user;
    $('account-manager').disabled = !user;
    const blocking = Boolean(editingAccount?.enabled) && !$('account-enabled').checked;
    $('account-block-field').hidden = !blocking;
    $('account-block-confirm').required = blocking;
  }

  function editAccount(value = null) {
    editingAccount = value;
    $('account-form').reset();
    $('account-note-field').hidden = getSession().account.role !== 'superadmin' && value?.id === getSession().account.accountId;
    $('account-note').value = value?.note || '';
    $('account-quota').value = value?.deviceLimit ?? 10;
    const self = value?.id === getSession().account.accountId;
    $('account-edit-title').textContent = value ? `Edit ${value.login}` : 'Add account';
    $('account-login').value = value?.login || '';
    $('account-role').value = value?.role || (getSession().account.role === 'superadmin' && !getAccounts().some(a => a.role === 'admin') ? 'admin' : 'user');
    $('account-role').disabled = Boolean(value) || getSession().account.role !== 'superadmin';
    for (const option of $('account-role').options) option.hidden = option.value === 'superadmin' && value?.role !== 'superadmin';
    $('account-manager').replaceChildren(...getAccounts().filter(a => a.role === 'admin').map(a => new Option(`${a.login}${a.active ? '' : ' (blocked)'}`, a.id)));
    if (value?.managerId) $('account-manager').value = value.managerId;
    if (getSession().account.role === 'admin') $('account-manager').value = getSession().account.accountId;
    $('account-enabled').checked = value ? value.enabled : true;
    $('account-enabled').disabled = self || value?.role === 'superadmin';
    $('account-password-field').hidden = self;
    $('account-password').required = !value;
    $('account-password').disabled = self;
    $('account-password-optional').hidden = !value;
    $('account-self-note').hidden = !self;
    accountFields();
    closePanel('accounts-dialog');
    openPanel('account-edit-dialog');
    notify('');
    $('account-login').focus();
  }

  function reset() {
    editingAccount = null;
    deletingAccount = null;
    $('account-form').reset();
    $('account-list').replaceChildren();
    $('audit-list').replaceChildren();
  }

  function init() {
    $('accounts').addEventListener('click', () => busy($('accounts'), openAccounts));
    $('accounts-reload').addEventListener('click', () => busy($('accounts-reload'), openAccounts));
    $('account-add').addEventListener('click', () => editAccount());
    $('account-role').addEventListener('change', accountFields);
    $('account-enabled').addEventListener('change', accountFields);
    $('account-edit-dialog').addEventListener('close', () => {
      $('account-password').value = '';
      $('account-block-confirm').checked = false;
    });
    $('account-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const password = $('account-password').value;
        const size = new TextEncoder().encode(password).length;
        if (password && (size < 12 || size > 256)) throw new Error('Password must contain 12 to 256 bytes.');
        const role = $('account-role').value;
        const note = $('account-note').value;
        if (new TextEncoder().encode(note).length > 2000) throw new Error('Note must not exceed 2000 bytes.');
        const next = {
          note,
          login: $('account-login').value.trim(),
          role,
          managerId: role === 'user' ? $('account-manager').value : '',
          enabled: $('account-enabled').checked,
          revision: editingAccount?.revision || 0,
          password
        };
        if (getSession().account.role === 'superadmin' && role !== 'superadmin') next.deviceLimit = Number($('account-quota').value);
        const self = editingAccount?.id === getSession().account.accountId;
        await api(editingAccount ? `/accounts/${editingAccount.id}` : '/accounts', editingAccount ? 'PUT' : 'POST', next);
        $('account-password').value = '';
        closePanel('account-edit-dialog');
        if (self) {
          signedOut();
          notify('Account saved. Sign in with your updated login.');
          return;
        }
        await load();
        await openAccounts();
        notify('Account saved. Affected account sessions have been signed out.');
      });
    });
    $('account-delete-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        await api(`/accounts/${deletingAccount.id}`, 'DELETE', {
          revision: deletingAccount.revision,
          confirm: $('account-delete-confirm').checked
        });
        closePanel('account-delete-dialog');
        deletingAccount = null;
        await load();
        await openAccounts();
        notify('Account deleted.');
      });
    });
    let before = 0;
    async function readAudit(older) {
      const entries = await api(older ? `/audit?before=${before}` : '/audit');
      if (!older) $('audit-list').replaceChildren();
      $('audit-more').hidden = entries.length < 100;
      before = entries.at(-1)?.id || 0;
      $('audit-list').append(...entries.map(entry => {
        const row = textElement('article', '', 'account-row');
        const titles = {
          'settings.update': 'Export defaults saved',
          'login.password.failed': 'Password sign-in failed',
          'login.mfa.failed': 'Second-factor sign-in failed',
          'login.succeeded': 'Signed in',
          'device.export.prepared': 'Device profile prepared for download',
          'configuration.export.prepared': 'Configuration archive prepared for download',
          'addresses.update': 'Server addresses saved',
          'keys.retention.enable': 'Client key storage enabled',
          'keys.retention.disable': 'Client key storage disabled',
          'keys.stored.purge': 'Saved client keys deleted'
        };
        const fields = {
          serverName: 'Server name',
          dns: 'DNS',
          mtu: 'MTU',
          keepalive: 'Keepalive',
          routes: 'Client routes',
          vpnHost: 'VPN domain/IP',
          panelOrigin: 'Panel address',
          retain: 'Key storage policy'
        };
        const target = entry.action.startsWith('login.') && entry.action.endsWith('.failed') && /^\d+$/.test(entry.target) ? `Attempts: ${entry.target}` : ['settings.update', 'addresses.update'].includes(entry.action) ? entry.target.split(',').map(field => fields[field] || field).join(', ') : entry.action === 'keys.stored.purge' ? `${entry.target} saved keys` : entry.action.startsWith('keys.retention.') ? 'Key storage policy' : entry.target;
        row.append(textElement('strong', titles[entry.action] || entry.action), textElement('p', `${entry.actorLogin ? `${entry.actorLogin} (${entry.actor})` : entry.actor} → ${target}`), textElement('p', new Date(entry.at).toLocaleString(), 'small muted'));
        return row;
      }));
      if (!older && !entries.length) $('audit-list').append(textElement('p', 'No events recorded yet.', 'muted'));
    }
    $('audit-more').addEventListener('click', () => busy($('audit-more'), () => readAudit(true)));
    $('audit').addEventListener('click', () => busy($('audit'), async () => {
      await readAudit(false);
      closePanel('accounts-dialog');
      openPanel('audit-dialog');
      notify('');
    }));
  }
  return {
    init,
    reset,
    open: openAccounts
  };
}
