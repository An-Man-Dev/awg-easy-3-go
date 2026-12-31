import {
  t,
  roleName,
  dateTime
} from './i18n.js';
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
      heading.append(textElement('h3', a.login), textElement('span', t('accountSummary', {
        role: roleName(a.role),
        state: a.active ? t('active') : a.enabled ? t('blockedByAdmin') : t('blocked'),
        factor: a.totpEnabled ? t('enabled') : t('off'),
        used: a.deviceCount,
        limit: a.role === 'superadmin' ? '∞' : a.deviceLimit
      }), 'small muted'));
      info.append(heading);
      if (a.managerId) info.append(textElement('p', t('managedBy', {
        name: getAccounts().find(m => m.id === a.managerId)?.login || a.managerId
      }), 'small muted'));
      const actions = textElement('div', '', 'actions');
      actions.append(button(t('devices'), () => accountDevices(a), 'primary'), button(t('edit'), () => editAccount(a)));
      if (a.id !== getSession().account.accountId && a.role !== 'superadmin') actions.append(button(t('delete'), () => {
        deletingAccount = a;
        $('account-delete-confirm').checked = false;
        $('account-delete-name').textContent = t('deleteNamed', {
          name: a.login
        });
        openPanel('account-delete-dialog');
        notify('');
      }, 'quiet danger-text'));
      actions.append(button(t('endSessions'), async () => {
        await api(`/accounts/${a.id}/sessions`, 'DELETE');
        if (a.id === getSession().account.accountId) signedOut();
        notify(t('sessionsEnded'));
      }));
      if (a.totpEnabled && a.id !== getSession().account.accountId) actions.append(button(t('resetFactor'), () => openAdminTOTP(a), 'quiet danger-text'));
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
    $('account-quota-help').hidden = unlimited;
    $('account-access-help').hidden = $('account-enabled').disabled;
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
    $('account-edit-title').textContent = value ? t('editNamed', {
      name: value.login
    }) : t('addAccount');
    $('account-login').value = value?.login || '';
    $('account-role').value = value?.role || (getSession().account.role === 'superadmin' && !getAccounts().some(a => a.role === 'admin') ? 'admin' : 'user');
    $('account-role').disabled = Boolean(value) || getSession().account.role !== 'superadmin';
    for (const option of $('account-role').options) option.hidden = option.value === 'superadmin' && value?.role !== 'superadmin';
    $('account-manager').replaceChildren(...getAccounts().filter(a => a.role === 'admin').map(a => new Option(`${a.login}${a.active ? '' : ' ' + t('blockedSuffix')}`, a.id)));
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
    openPanel('account-edit-dialog');
    notify('');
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
    $('account-edit-dialog').addEventListener('dismiss', () => {
      editingAccount = null;
      $('account-form').reset();
    });
    $('account-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const password = $('account-password').value;
        const size = new TextEncoder().encode(password).length;
        if (password && (size < 12 || size > 256)) throw new Error(t('passwordLength'));
        const role = $('account-role').value;
        const note = $('account-note').value;
        if (new TextEncoder().encode(note).length > 2000) throw new Error(t('noteLength'));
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
        closePanel('account-edit-dialog');
        if (self) {
          signedOut();
          notify(t('loginChanged'));
          return;
        }
        await load();
        await openAccounts();
        notify(t('accountSaved'));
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
        notify(t('accountDeleted'));
      });
    });
    let before = 0;
    async function readAudit(older) {
      const entries = await api(older ? `/audit?before=${before}` : '/audit');
      if (!older) $('audit-list').replaceChildren();
      $('audit-more').hidden = entries.length < 100;
      before = entries.at(-1)?.id || 0;
      const titles = {
        'account.create': t('auditCreate'),
        'account.update': t('auditEdit'),
        'account.delete': t('auditDelete'),
        'account.password': t('auditPassword'),
        'account.password.recover': t('auditRecover'),
        'account.reset-password': t('auditPasswordReset'),
        'account.sessions.revoke': t('auditSessions'),
        'account.totp.enable': t('auditMfaOn'),
        'account.totp.disable': t('auditMfaOff'),
        'account.totp.reset': t('auditMfaReset'),
        'account.totp.recover': t('auditMfaRecovery'),
        'account.recovery-codes.replace': t('auditCodes'),
        'configuration.import': t('auditImport'),
        'configuration.import.selected': t('auditSelected'),
        'device.create': t('auditDeviceAdded'),
        'device.update': t('auditDeviceEdited'),
        'device.delete': t('auditDeviceRemoved'),
        'device.reissue': t('auditReissue'),
        'settings.update': t('auditSettings'),
        'login.password.failed': t('auditLoginFailed'),
        'login.mfa.failed': t('auditMfaFailed'),
        'login.succeeded': t('auditSignedIn'),
        'device.export.prepared': t('auditDevice'),
        'configuration.export.prepared': t('auditExport'),
        'addresses.update': t('auditAddresses'),
        'keys.retention.enable': t('auditStorageOn'),
        'keys.retention.disable': t('auditStorageOff'),
        'keys.stored.purge': t('auditPurge')
      };
      const fields = {
        serverName: t('serverName'),
        dns: 'DNS',
        mtu: 'MTU',
        keepalive: 'Keepalive',
        routes: t('routes'),
        vpnHost: t('vpnAddress'),
        panelOrigin: t('panelAddress'),
        retain: t('keyPolicy')
      };
      $('audit-list').append(...entries.map(entry => {
        const row = textElement('article', '', 'account-row');
        const target = entry.action.startsWith('login.') && entry.action.endsWith('.failed') && /^\d+$/.test(entry.target) ? t('attempts', {
          count: entry.target
        }) : ['settings.update', 'addresses.update'].includes(entry.action) ? entry.target.split(',').map(field => fields[field] || field).join(', ') : entry.action === 'keys.stored.purge' ? t('savedKeys', {
          count: entry.target
        }) : entry.action.startsWith('keys.retention.') ? t('keyPolicy') : entry.target;
        row.append(textElement('strong', titles[entry.action] || entry.action), textElement('p', `${entry.actorLogin ? `${entry.actorLogin} (${entry.actor})` : entry.actor} → ${target}`), textElement('p', dateTime(entry.at), 'small muted'));
        return row;
      }));
      if (!older && !entries.length) $('audit-list').append(textElement('p', t('emptyLog'), 'muted'));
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
