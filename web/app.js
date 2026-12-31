import {
  initLanguage,
  t,
  roleName
} from './modules/i18n.js';
import {
  createDevices
} from './modules/devices.js';
import {
  createKeyPolicy
} from './modules/key-policy.js';
import {
  createSecurity
} from './modules/security.js';
import {
  createSettings
} from './modules/settings.js';
import {
  createAccounts
} from './modules/accounts.js';
import {
  createTransfer
} from './modules/transfer.js';
import {
  createAPI
} from './modules/api.js';
import {
  createNavigation,
  initMobileMenu
} from './modules/navigation.js';
import {
  createConfirmation
} from './modules/confirmation.js';
import {
  createNetworkStatus
} from './modules/network-status.js';

const $ = id => document.getElementById(id);
let csrf = '',
  account = null,
  accounts = [],
  pendingActions = 0,
  sessionGeneration = 0;
// app.js composes sections. Modules receive only the state and operations they use.
const getSession = () => ({
  csrf,
  account,
  generation: sessionGeneration
});
initLanguage();
const menu = initMobileMenu();
const navigation = createNavigation({
  getSession,
  getDeviceOwner: () => deviceSection.owner
});
const {
  openPanel,
  closePanel
} = navigation;
const confirmation = createConfirmation({
  getTargetName: id => accounts.find(a => a.id === id)?.login || deviceSection.getTargetName(id),
  notify: (...args) => notify(...args)
});
const api = createAPI({
  getSession,
  requestActionProof: (...args) => confirmation.request(...args),
  onUnauthorized: signedOut,
  onNetworkChangeStart: () => networkStatus.changeStarted(),
  onNetworkChangeEnd: () => networkStatus.changeEnded()
});
const networkStatus = createNetworkStatus({
  getSession,
  api,
  busy,
  notify: (...args) => notify(...args)
});

const ui = {
  busy,
  openPanel,
  closePanel,
  textElement,
  button,
  notify: (...args) => notify(...args)
};
const settingsSection = createSettings({
  api,
  getSession,
  signedOut,
  showServerName,
  ui
});
const accountSection = createAccounts({
  api,
  getSession,
  getAccounts: () => accounts,
  setAccounts: value => {
    accounts = value;
  },
  deviceName: id => deviceSection.getTargetName(id),
  accountDevices: owner => deviceSection.forAccount(owner),
  openAdminTOTP: (...args) => securitySection.openAdminTOTP(...args),
  signedOut,
  load,
  ui
});
const transferSection = createTransfer({
  api,
  getSession,
  configureSecurityFields: () => securitySection.configureFields(),
  signedOut,
  ui
});

const securitySection = createSecurity({
  api,
  getSession,
  setCSRF: value => {
    csrf = value;
  },
  signedOut,
  load,
  openAccounts: () => accountSection.open(),
  ui
});

const deviceSection = createDevices({
  api,
  getSession,
  getAccounts: () => accounts,
  isBusy: () => pendingActions > 0,
  load,
  openAccounts: () => accountSection.open(),
  ui
});
const keyPolicySection = createKeyPolicy({
  clearProfile: () => deviceSection.clearProfile(),
  api,
  getSession,
  load,
  ui
});

const notify = (message, error = false) => {
  const popup = $('action-confirmation').open ? $('action-confirmation') : document.querySelector('dialog.popup[open]');
  let status = $('notice');
  if (popup) {
    status.hidden = true;
    status = popup.querySelector('.dialog-status');
    if (!status) {
      status = document.createElement('p');
      status.setAttribute('role', 'status');
      popup.append(status);
    }
    status.className = 'dialog-status notice';
  } else {
    status.className = 'notice';
  }
  status.classList.toggle('error', error);
  status.textContent = message;
  status.hidden = !message;
  if (popup && message) status.scrollIntoView({
    block: 'nearest'
  });
};

function signedOut() {
  sessionGeneration++;
  confirmation.cancel();
  networkStatus.stop();
  $('network-status').hidden = true;
  $('network-warning').hidden = true;
  $('network-reapply-confirm').checked = false;
  $('network-reapply-options').open = false;
  menu.close();
  navigation.reset();
  $('navigation').hidden = true;
  $('menu-toggle').hidden = true;
  transferSection.clear();
  securitySection.clear();
  securitySection.resetLogin();
  account = null;
  accounts = [];
  accountSection.reset();
  for (const id of ['accounts', 'own-password', 'signed-in-as', 'security']) $(id).hidden = true;
  deviceSection.reset();
  keyPolicySection.reset();
  csrf = '';
  settingsSection.reset();
  $('settings').hidden = true;
  document.title = 'AWG Panel';
  $('dashboard').hidden = true;
  $('logout').hidden = true;
  $('login-view').hidden = false;

}
async function busy(button, action) {
  button.disabled = true;
  pendingActions++;
  $('navigation').inert = true;
  $('menu-toggle').disabled = true;
  $('network-settings').disabled = true;
  $('language').disabled = true;
  $('logout').disabled = true;
  for (const control of document.querySelectorAll('.close-dialog, #devices-back')) control.disabled = true;
  try {
    await action();
  } catch (error) {
    notify(error.message, true);
  } finally {
    button.disabled = false;
    pendingActions--;
    $('navigation').inert = pendingActions > 0;
    $('menu-toggle').disabled = pendingActions > 0;
    $('network-settings').disabled = pendingActions > 0;
    $('language').disabled = pendingActions > 0;
    $('logout').disabled = pendingActions > 0;
    for (const control of document.querySelectorAll('.close-dialog, #devices-back')) control.disabled = pendingActions > 0;
  }
}
async function load() {
  const session = await api('/session');
  csrf = session.csrf;
  account = session;
  accounts = await api('/accounts');
  account.totpEnabled = Boolean(accounts.find(a => a.id === account.accountId)?.totpEnabled);
  securitySection.configureFields();
  $('security').hidden = false;
  $('accounts').hidden = session.role === 'user';
  $('own-password').hidden = false;
  $('signed-in-as').hidden = false;
  $('signed-in-as').textContent = `${session.login} · ${roleName(session.role)}`;
  const nextPeers = await api('/peers');
  $('login-view').hidden = true;
  $('navigation').hidden = false;
  $('menu-toggle').hidden = false;
  $('server-navigation').hidden = session.role !== 'superadmin';
  $('audit').hidden = session.role !== 'superadmin';
  if (navigation.currentPanel === 'login-view') openPanel('dashboard');
  $('logout').hidden = false;
  $('network-mode').textContent = session.ipv6 ? 'IPv4 + IPv6' : 'IPv4';
  $('endpoint').textContent = session.endpoint;
  $('settings').hidden = session.role !== 'superadmin';
  showServerName(session.serverName || 'AWG Panel');
  deviceSection.update(nextPeers);
  networkStatus.start();
}

function button(text, handler, className = 'quiet') {
  const b = document.createElement('button');
  b.textContent = text;
  b.className = className;
  b.addEventListener('click', () => busy(b, handler));
  return b;
}

function textElement(tag, text, className = '') {
  const e = document.createElement(tag);
  e.textContent = text;
  e.className = className;
  return e;
}

function showServerName(name) {
  $('server-name-display').textContent = name;
  document.title = `${name} · AWG Panel`;
}

for (const button of document.querySelectorAll('.close-dialog')) {
  const panel = button.closest('.panel, .popup');
  button.addEventListener('click', () => {
    const request = new Event('before-dismiss', {
      cancelable: true
    });
    if (panel.dispatchEvent(request)) closePanel(panel.id);
  });
  panel.addEventListener('cancel', event => {
    event.preventDefault();
    button.click();
  });
}
try {
  document.documentElement.dataset.theme = localStorage.getItem('awg-theme') || '';
} catch (_) {
  /* Storage may be disabled. */
}
const systemTheme = matchMedia('(prefers-color-scheme: dark)');

function isDarkTheme() {
  const theme = document.documentElement.dataset.theme;
  return theme ? theme === 'dark' : systemTheme.matches;
}

function updateThemeButton() {
  const dark = isDarkTheme();
  const label = dark ? t('lightTheme') : t('darkTheme');
  $('theme').title = label;
  $('theme').setAttribute('aria-label', label);
  $('theme-moon').toggleAttribute('hidden', dark);
  $('theme-sun').toggleAttribute('hidden', !dark);
}

updateThemeButton();
systemTheme.addEventListener('change', updateThemeButton);
$('theme').addEventListener('click', () => {
  const next = isDarkTheme() ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  updateThemeButton();
  try {
    localStorage.setItem('awg-theme', next);
  } catch (_) {
    /* Theme still works for this page. */
  }
});
window.addEventListener('pagehide', () => {
  sessionGeneration++;
  networkStatus.stop();
  transferSection.clear();
  securitySection.clear();
  deviceSection.reset();
  $('password-form').reset();
  $('account-password').value = '';
  $('password').value = '';
});

deviceSection.init();
keyPolicySection.init();
securitySection.init();
settingsSection.init();
accountSection.init();
transferSection.init();
confirmation.init();
networkStatus.init();

function start() {
  load().catch(error => {
    signedOut();
    if (error.status !== 401) notify(error.message, true);
  });
}
window.addEventListener('pageshow', event => {
  if (event.persisted) start();
});
start();
