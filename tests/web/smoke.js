// Synthetic API only: this fixture never connects to a panel or uses real credentials.
const errors = [];
addEventListener('error', event => errors.push(event.message));
addEventListener('unhandledrejection', event => errors.push(String(event.reason)));
let signedIn = true;
const owner = { id: 'root', login: 'admin', role: 'superadmin', active: true, enabled: true, deviceLimit: 0 };
const settings = { revision: 1, serverName: 'Fixture', client: { dns: ['1.1.1.1'], mtu: 1280, persistentKeepalive: 25, allowedIPs: ['0.0.0.0/0'] } };
const mutations = [];
globalThis.fetch = async (url, options = {}) => {
  const path = String(url).replace(/^\/api/, '');
  const method = options.method || 'GET';
  let data, status = 200;
  if (path === '/session') {
    status = signedIn ? 200 : 401;
    data = signedIn ? { csrf: 'fixture', accountId: 'root', role: 'superadmin', login: 'admin', ipv6: false, endpoint: 'fixture.invalid:51820', serverName: 'Fixture', retainKeys: false } : { error: 'Authentication required' };
  } else if (path === '/accounts') data = [owner];
  else if (path === '/peers') data = [
    { id: 'own-device', ownerId: 'root', name: 'Own device', enabled: true, group: 'home', address4: '10.8.0.2', activity: { state: 'never' } },
    { id: 'other-device', ownerId: 'other', name: 'Other device', enabled: true, group: 'home', address4: '10.8.0.3', activity: { state: 'never' } }
  ];
  else if (path === '/account/totp') data = { enabled: false, recoveryRemaining: 0 };
  else if (path === '/key-policy') data = { revision: 1, retain: false, storedKeys: 0 };
  else if (path === '/addresses') data = { revision: 1, vpnHost: 'fixture.invalid', panelOrigin: '' };
  else if (path === '/transfer') data = { importAvailable: true, requirements: { protocol: 'amneziawg3', udpPort: 51820, panelPort: 8881, ipv6: false } };
  else if (path === '/network-status') data = { state: mutations.length ? 'applied' : 'error', canRetry: true };
  else if (path === '/settings') data = settings;
  else if (path === '/network-reapply') {
    if (!options.headers['X-Action-Password-Base64']) {
      status = 428; data = { confirmation: 'password' };
    } else { mutations.push(path); data = { state: 'applied' }; }
  } else if (path === '/login') data = { mfaRequired: true };
  else if (path === '/login/verify') { signedIn = true; data = { csrf: 'fixture' }; }
  else if (path === '/logout') { signedIn = false; data = {}; }
  else throw new Error(`Unexpected fixture request: ${method} ${path}`);
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
};

const waitFor = async predicate => {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (errors.length) throw new Error(errors.join('; '));
    if (predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  throw new Error('Timed out waiting for UI state: ' + document.getElementById('notice').textContent);
};
const check = (condition, message) => { if (!condition) throw new Error(message); };
addEventListener('DOMContentLoaded', async () => {
  const $ = id => document.getElementById(id);
  try {
    await waitFor(() => !$('dashboard').hidden && !$('navigation').inert);
    const russian = document.documentElement.lang === 'ru';
    check($('language').value === document.documentElement.lang, 'Language selection out of sync');
    check($('devices-title').textContent === (russian ? 'Мои устройства' : 'My devices'), 'Device view failed');
    check($('devices').children.length === 1 && !$('devices').textContent.includes('Other device'), 'Device owner filtering failed');
    $('add').click();
    check($('device-dialog').open && !$('dashboard').hidden, 'Device editor did not open over dashboard');
    $('device-dialog').querySelector('.close-dialog').click();
    for (const [button, panel] of [['own-password', 'password-dialog'], ['security', 'security-dialog'], ['change-addresses', 'addresses-dialog'], ['key-policy', 'key-policy-dialog'], ['transfer', 'transfer-dialog']]) {
      $(button).click();
      await waitFor(() => !$(panel).hidden && !$('navigation').inert);
      check($(button).getAttribute('aria-current') === 'page', 'Section not selected: ' + button);
    }
    $('settings').click();
    await waitFor(() => !$('settings-dialog').hidden && !$('navigation').inert);
    check($('settings-name').value === 'Fixture', 'Settings did not load');
    $('my-devices').click();
    await waitFor(() => !$('dashboard').hidden && !$('navigation').inert);
    $('accounts').click();
    await waitFor(() => !$('accounts-dialog').hidden && !$('navigation').inert);
    check($('account-list').textContent.includes('admin'), 'Account list did not render');
    const edit = [...$('account-list').querySelectorAll('button')].find(button => button.textContent === (russian ? 'Изменить' : 'Edit'));
    for (const trigger of [$('account-add'), edit]) {
      trigger.click();
      await waitFor(() => $('account-edit-dialog').open && !$('navigation').inert);
      check(!$('accounts-dialog').hidden, 'Account editor replaced the list');
      $('account-edit-dialog').querySelector('.close-dialog').click();
      check(!$('account-edit-dialog').open && !$('accounts-dialog').hidden, 'Account editor did not return to list');
    }
    $('my-devices').click();
    await waitFor(() => !$('dashboard').hidden && !$('navigation').inert);
    await waitFor(() => !$('network-warning').hidden);
    check(!$('network-status').getClientRects().length, 'VPN controls visible outside settings');
    $('network-settings').click();
    await waitFor(() => !$('settings-dialog').hidden && !$('navigation').inert);
    check(document.activeElement === $('network-reapply-options').querySelector('summary'), 'VPN service not focused');
    $('network-reapply-options').open = true;
    $('network-reapply-confirm').checked = true;
    $('network-reapply-confirm').dispatchEvent(new Event('change'));
    await waitFor(() => !$('network-reapply').disabled);
    $('network-reapply').click();
    await waitFor(() => $('action-confirmation').open);
    check(!$('settings-dialog').hidden, 'Settings disappeared during confirmation');
    $('action-proof').value = 'synthetic-password';
    $('action-confirm-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await waitFor(() => mutations.length === 1 && !$('navigation').inert);
    await waitFor(() => $('network-warning').hidden && $('network-status-text').textContent === (russian ? 'Конфигурация VPN применена' : 'VPN configuration applied'));
    check($('action-proof').value === '', 'Confirmation secret retained');
    $('logout').click();
    await waitFor(() => !$('login-view').hidden && $('navigation').hidden);
    check($('account-list').children.length === 0, 'Account UI retained after logout');
    $('password').value = 'synthetic-password';
    $('login-form').requestSubmit($('login-form').querySelector('button[type=submit]'));
    await waitFor(() => !$('login-mfa-form').hidden && !$('navigation').inert);
    check($('password').value === '', 'Password retained after login challenge');
    $('login-code').value = '123456';
    $('login-mfa-form').requestSubmit($('login-mfa-form').querySelector('button[type=submit]'));
    await waitFor(() => !$('dashboard').hidden && !$('navigation').inert);
    check($('login-code').value === '', 'Login code retained');
    window.dispatchEvent(new Event('pagehide'));
    check($('vpn-link').value === '', 'Profile survived page exit');
    check(!errors.length, errors.join('; '));
    document.body.dataset.smoke = 'passed';
  } catch (error) {
    document.body.dataset.smoke = 'failed';
    const report = document.createElement('pre');
    report.id = 'smoke-error'; report.textContent = String(error); document.body.append(report);
  }
});
