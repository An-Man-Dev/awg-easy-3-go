import { readFileSync, readdirSync } from 'node:fs';
import en from '../../web/locales/en.js';
import ru from '../../web/locales/ru.js';
import { apiMessage, importLine, resolveLanguage, translate } from '../../web/modules/i18n.js';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createAPI } from '../../web/modules/api.js';
import { createNavigation } from '../../web/modules/navigation.js';
import { createConfirmation } from '../../web/modules/confirmation.js';
import { createNetworkStatus } from '../../web/modules/network-status.js';

const session = { csrf: 'test-csrf', account: { accountId: 'owner', role: 'superadmin' } };
const response = (status, data) => ({ status, ok: status < 400, json: async () => data });
function transport(overrides) {
  return createAPI({ getSession: () => session, requestActionProof: async () => ({}),
    onUnauthorized() {}, onNetworkChangeStart() {}, onNetworkChangeEnd() {}, ...overrides });
}

test('confirmation retries the same operation once and clears the proof', async () => {
  const requests = [], proof = { 'X-Action-TOTP': '123456' };
  let starts = 0, ends = 0;
  const api = transport({
    onNetworkChangeStart: () => starts++, onNetworkChangeEnd: () => ends++,
    requestActionProof: async (path, method, body, mode) => {
      assert.deepEqual([path, method, body, mode], ['/peers/device', 'DELETE', { confirm: true }, 'totp']);
      return proof;
    },
    fetchRequest: async (url, options) => {
      requests.push([url, options]);
      return requests.length === 1 ? response(428, { confirmation: 'totp' }) : response(200, { ok: true });
    }
  });
  assert.deepEqual(await api('/peers/device', 'DELETE', { confirm: true }), { ok: true });
  assert.equal(requests.length, 2);
  assert.equal(requests[0][1].body, requests[1][1].body);
  assert.equal(requests[1][1].headers['X-CSRF-Token'], session.csrf);
  assert.equal(requests[1][1].headers['X-Action-TOTP'], '123456');
  assert.equal(proof['X-Action-TOTP'], '');
  assert.deepEqual([starts, ends], [2, 2]);
});

test('cancelled confirmation never resends a mutation', async () => {
  let requests = 0;
  const api = transport({
    fetchRequest: async () => { requests++; return response(428, { confirmation: 'password' }); },
    requestActionProof: async () => { throw new Error('Action cancelled.'); }
  });
  await assert.rejects(api('/peers/device', 'DELETE'), /cancelled/);
  assert.equal(requests, 1);
});

test('GET export with proof includes CSRF; 401 ends the session except during login', async () => {
  let ended = 0;
  const api = transport({ onUnauthorized: () => ended++, fetchRequest: async (url, options) => {
    if (url.endsWith('/export')) assert.equal(options.headers['X-CSRF-Token'], session.csrf);
    return response(401, { error: 'Authentication required' });
  } });
  await assert.rejects(api('/peers/device/export', 'GET', undefined, undefined, { 'X-Action-Password': 'fixture' }));
  await assert.rejects(api('/login', 'POST', {}));
  assert.equal(ended, 1);
});

test('failed fetch balances the network change indicator', async () => {
  let active = 0;
  const api = transport({ onNetworkChangeStart: () => active++, onNetworkChangeEnd: () => active--,
    fetchRequest: async () => { throw new Error('offline'); } });
  await assert.rejects(api('/peers/device', 'PATCH', {}), /offline/);
  assert.equal(active, 0);
});

// A small DOM fixture for module lifecycle tests; full application loading is checked in Chromium.
function dom(t) {
  class Element extends EventTarget {
    hidden = true; value = ''; textContent = ''; checked = false;
    attributes = new Map();
    open = false;
    showModal() { this.open = true; }
    close() { this.open = false; }
    querySelector() { return null; }
    focus() {}
    setAttribute(k, v) { this.attributes.set(k, v); }
    removeAttribute(k) { this.attributes.delete(k); }
    querySelectorAll() { return []; }
  }
  const elements = new Map();
  const get = id => {
    if (!elements.has(id)) elements.set(id, new Element());
    return elements.get(id);
  };
  const previous = { document: globalThis.document, window: globalThis.window };
  globalThis.document = { getElementById: get, querySelectorAll: () => [] };
  globalThis.window = Object.assign(new EventTarget(), { scrollTo() {} });
  t.after(() => Object.assign(globalThis, previous));
  return get;
}

test('navigation closes the old panel exactly once and preserves parent navigation', t => {
  const get = dom(t);
  const navigation = createNavigation({ getSession: () => session, getDeviceOwner: () => 'owner' });
  let closed = 0;
  get('security-dialog').addEventListener('close', () => closed++);
  navigation.openPanel('security-dialog');
  navigation.openPanel('totp-setup-dialog');
  assert.equal(closed, 1);
  navigation.closePanel('totp-setup-dialog');
  assert.equal(navigation.currentPanel, 'security-dialog');
  assert.equal(get('security-dialog').hidden, false);
});

test('settings confirmation names DNS and routes and returns to the edited form', async t => {
  const get = dom(t);
  const confirmation = createConfirmation({ getTargetName: () => '', notify() {} });
  confirmation.init();
  get('settings-dialog').hidden = false;
  get('settings-dns1').value = '9.9.9.9';
  const pending = confirmation.request('/settings', 'PUT', {}, 'totp');
  assert.equal(get('action-confirmation').open, true);
  assert.equal(get('settings-dialog').hidden, false);
  const description = get('action-description').textContent;
  get('action-proof').value = '123456';
  get('action-confirm-form').dispatchEvent(new Event('submit'));
  assert.deepEqual(await pending, { 'X-Action-TOTP': '123456' });
  assert.match(description, /DNS.*AllowedIPs/);
  assert.equal(get('settings-dialog').hidden, false);
  assert.equal(get('settings-dns1').value, '9.9.9.9');
});

test('password confirmation preserves UTF-8 and surrounding spaces in Fetch headers', async t => {
  const get = dom(t);
  const confirmation = createConfirmation({ getTargetName: () => 'device', notify() {} });
  confirmation.init();
  const pending = confirmation.request('/peers/device', 'DELETE', {}, 'password');
  const password = '  Пароль с пробелами  ';
  get('action-proof').value = password;
  get('action-confirm-form').dispatchEvent(new Event('submit'));
  const headers = new Headers(await pending);
  assert.equal(Buffer.from(headers.get('X-Action-Password-Base64'), 'base64').toString('utf8'), password);
});

test('confirmation restores the form, clears input and rejects on cancellation', async t => {
  const get = dom(t);
  const confirmation = createConfirmation({ getTargetName: () => 'device', notify() {} });
  confirmation.init();
  get('dashboard').hidden = false;
  const pending = confirmation.request('/peers/device', 'DELETE', {}, 'totp');
  get('action-proof').value = '123456';
  get('action-cancel').dispatchEvent(new Event('click'));
  await assert.rejects(pending, /cancelled/);
  assert.equal(get('action-proof').value, '');
  assert.equal(get('action-confirmation').open, false);
  assert.equal(get('dashboard').hidden, false);
});

test('stopping network polling aborts the request and ignores its late response', async t => {
  const get = dom(t);
  let resolve, signal;
  const status = createNetworkStatus({ getSession: () => session, busy() {}, notify() {},
    api: (_path, _method, _body, requestSignal) => {
      signal = requestSignal;
      return new Promise(done => { resolve = done; });
    } });
  status.start();
  status.stop();
  assert.equal(signal.aborted, true);
  resolve({ state: 'applied' });
  await new Promise(done => setImmediate(done));
  assert.equal(get('network-status-text').textContent, '');
});

test('a response from an ended session is not published to callers', async () => {
  let generation = 0, resolve;
  const api = transport({ getSession: () => ({ ...session, generation }),
    fetchRequest: () => new Promise(done => { resolve = done; }) });
  const pending = api('/accounts');
  generation++;
  resolve(response(200, [{ id: 'old-account' }]));
  await assert.rejects(pending, /Session changed/);
});

test('confirmation cannot resend a mutation after the session changes', async () => {
  let generation = 0, requests = 0;
  const proof = { 'X-Action-Password': 'fixture' };
  const api = transport({ getSession: () => ({ ...session, generation }),
    fetchRequest: async () => { requests++; return response(428, { confirmation: 'password' }); },
    requestActionProof: async () => { generation++; return proof; } });
  await assert.rejects(api('/peers/device', 'DELETE'), /Session changed/);
  assert.equal(requests, 1);
  assert.equal(proof['X-Action-Password'], '');
});

test('archive upload frames UTF-8 metadata separately from binary file bytes', async () => {
  const bytes = Uint8Array.of(0, 255, 13, 10, 128);
  const api = transport({ fetchRequest: async (_url, options) => {
    assert.equal(options.headers['Content-Type'], 'application/vnd.awg-panel.transfer');
    const data = await options.body.arrayBuffer();
    const length = new DataView(data).getUint32(0);
    const meta = JSON.parse(new TextDecoder().decode(data.slice(4, 4 + length)));
    assert.deepEqual(meta, {secret: ' тестовый пароль ', ticket: 'preview'});
    assert.deepEqual(new Uint8Array(data, 4 + length), bytes);
    return response(200, {});
  }});
  await api('/transfer/import', 'POST', {archive: new Blob([bytes]), secret: ' тестовый пароль ', ticket: 'preview'});
});

test('saved language takes precedence over browser language', () => {
  assert.equal(resolveLanguage('en', 'ru-RU'), 'en');
  assert.equal(resolveLanguage('ru', 'de-DE'), 'ru');
  assert.equal(resolveLanguage('invalid', 'RU-ru'), 'ru');
  assert.equal(resolveLanguage(null, 'de-DE'), 'en');
  assert.equal(resolveLanguage(null, undefined), 'en');
});

test('both languages cover UI keys and preserve interpolation parameters', () => {
  const keys = object => Object.keys(object).sort();
  const tokens = text => (text.match(/\{\w+\}/g) || []).sort();
  function compare(source, target) {
    assert.deepEqual(keys(target), keys(source));
    for (const [key, text] of Object.entries(source)) {
      if (typeof text === 'string') {
        assert.ok(target[key].trim(), key);
        assert.deepEqual(tokens(target[key]), tokens(text), key);
      } else if (text.other) {
        for (const form of ['one', 'few', 'many', 'other']) {
          assert.deepEqual(tokens(target[key][form]), tokens(text.other), key);
        }
      } else compare(text, target[key]);
    }
  }
  compare(en, ru);
  const root = new URL('../../web/', import.meta.url);
  const read = path => readFileSync(new URL(path, root), 'utf8');
  for (const [, key] of read('index.html').matchAll(/data-i18n(?:-[\w-]+)?="([^"]+)"/g)) {
    assert.equal(typeof en[key], 'string', key);
  }
  const modules = readdirSync(new URL('modules/', root)).filter(name => name.endsWith('.js'));
  for (const path of ['app.js', ...modules.map(name => 'modules/' + name)]) {
    for (const [, key] of read(path).matchAll(/\bt\(['"]([^'"]+)['"]/g)) {
      assert.ok(Object.hasOwn(en, key), path + ' ' + key);
    }
  }
});

test('plural forms and user-supplied values survive formatting', () => {
  for (const [count, ending] of [[1, 'код'], [2, 'кода'], [5, 'кодов'], [11, 'кодов'], [21, 'код']]) {
    assert.ok(translate('ru', 'remaining', { count }).endsWith(' ' + ending));
  }
  assert.equal(translate('en', 'remaining', { count: 1 }), 'Enabled · 1 unused recovery code');
  const name = '$& <Home> {name}';
  assert.equal(translate('ru', 'connectNamed', { name }), 'Подключить «' + name + '»');
});

test('API translation prefers codes and preserves unknown messages', () => {
  assert.equal(apiMessage({ code: 'invalidCredentials', error: 'Changed' }, '', 'ru'), ru.errors.invalidCredentials);
  assert.equal(apiMessage({ error: en.errors.routes }, '', 'ru'), ru.errors.routes);
  assert.equal(apiMessage({ error: 'New error' }, '', 'ru'), 'New error');
  assert.equal(importLine('add device: Home → 10.8.0.2 (owner user)', 'ru'),
    'Добавить устройство «Home» → 10.8.0.2 (владелец user)');
  assert.equal(importLine('Import setting: Server name: Home → Guest', 'ru'), 'Название сервера: Home → Guest');
  assert.equal(importLine('Unknown warning', 'ru'), 'Unknown warning');
});
