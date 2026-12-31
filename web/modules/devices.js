import {
  t,
  dateTime,
  apiMessage
} from './i18n.js';
import {
  localProfileReady
} from './local-profile.js';
export function createDevices({
  api,
  getSession,
  getAccounts,
  isBusy,
  load,
  openAccounts,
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
  let peers = [],
    editing = null,
    deleting = null,
    deviceOwner = '';
  let activityTimer = null,
    activitySequence = 0,
    shareSequence = 0;
  let qrFrames = [],
    qrPart = 0,
    qrTimer = null;
  let reissuing = null,
    sharePeerID = '',
    shareKeyVersion = '',
    shareNoStoredKey = false;
  let issuedConfig = '',
    shareDeadline = 0,
    shareExpiryTimer = null;

  function ownDevices() {
    deviceOwner = getSession().account.accountId;
    $('search').value = '';
    $('filter').value = 'all';
    render();
    openPanel('dashboard');
  }
  async function accountDevices(owner) {
    const updated = await api('/peers');
    if (!getSession().csrf) return;
    peers = updated;
    deviceOwner = owner.id;
    $('search').value = '';
    $('filter').value = 'all';
    render();
    openPanel('dashboard');
  }

  function render() {
    invalidateShare();
    const owned = peers.filter(p => p.ownerId === (deviceOwner || getSession().account?.accountId));
    $('devices-title').textContent = !deviceOwner || deviceOwner === getSession().account?.accountId ? t('myDevices') : t('ownerDevices', {
      name: getAccounts().find(a => a.id === deviceOwner)?.login || t('account')
    });
    $('devices-back').hidden = !deviceOwner || deviceOwner === getSession().account?.accountId;
    const owner = getAccounts().find(a => a.id === (deviceOwner || getSession().account?.accountId));
    $('device-count').textContent = `${owned.length} / ${owner?.role === 'superadmin' ? '∞' : owner?.deviceLimit ?? '—'}`;
    $('device-count').title = t('quotaTooltip');
    $('enabled-count').textContent = owned.filter(p => p.enabled && !p.accountBlocked).length;
    const query = $('search').value.toLowerCase(),
      group = $('filter').value;
    const visible = owned.filter(p => (group === 'all' || p.group === group) && `${p.name} ${p.address4} ${p.address6 || ''}`.toLowerCase().includes(query));
    $('empty').hidden = visible.length > 0;
    $('devices').replaceChildren(...visible.map(p => {
      const card = textElement('article', '', `device-card${p.enabled ? '' : ' paused'}`);
      card.dataset.id = p.id;
      const top = textElement('div', '', 'card-top');
      top.append(textElement('span', p.group === 'home' ? t('homeBadge') : t('guestBadge'), `badge ${p.group}`), textElement('span', p.accountBlocked ? t('accountBlocked') : p.enabled ? t('enabled') : t('disabled'), 'small muted'));
      const addresses = textElement('div', '', 'device-addresses mono muted');
      addresses.append(textElement('p', p.address4));
      if (p.address6) addresses.append(textElement('p', p.address6, 'small'));
      const activity = textElement('p', '', 'device-activity small');
      setActivity(activity, p);
      card.append(top, textElement('h2', p.name), addresses, activity);
      if (!p.storedPrivateKey) card.append(textElement('p', t('keyMissing'), 'device-key-note small muted'));
      card.append(deviceActions(p));
      return card;
    }));
  }

  function deviceIcon(name) {
    const icon = $('device-icons').content.querySelector(`[data-icon="${name}"]`).cloneNode(true);
    icon.setAttribute('aria-hidden', 'true');
    return icon;
  }

  function deviceActions(peer) {
    const actions = textElement('div', '', 'card-actions');
    const more = textElement('details', '', 'device-more');
    const toggle = document.createElement('summary');
    toggle.title = t('more');
    toggle.setAttribute('aria-label', t('moreFor', {
      name: peer.name
    }));
    toggle.append(deviceIcon('more'));
    const menu = textElement('div', '', 'device-menu');
    more.append(toggle, menu);
    more.addEventListener('toggle', () => {
      if (!more.open) return;
      const rect = toggle.getBoundingClientRect();
      more.classList.toggle('above', innerHeight - rect.bottom < menu.offsetHeight + 8 && rect.top >= menu.offsetHeight + 8);
    });

    function action(icon, label, handler, style = 'quiet', iconOnly = false) {
      const control = button(iconOnly ? '' : label, handler, style);
      control.prepend(deviceIcon(icon));
      control.title = label;
      control.setAttribute('aria-label', `${label} — ${peer.name}`);
      return control;
    }

    if (peer.storedPrivateKey) actions.append(action('qr', t('connect'), () => share(peer), 'primary'));
    actions.append(action('edit', t('edit'), () => edit(peer), 'quiet', true));
    actions.append(action('power', peer.enabled ? t('disable') : t('enable'), async () => {
      await api(`/peers/${peer.id}`, 'PATCH', {
        enabled: !peer.enabled
      });
      await load();
      notify(t('deviceUpdated'));
    }, peer.enabled ? 'quiet power-on' : 'quiet muted', true));
    menu.append(action('reissue', t('reissue'), () => reissue(peer)));
    menu.append(action('remove', t('removeDevice'), () => {
      deleting = peer.id;
      $('delete-description').textContent = t('removeNamed', {
        name: peer.name
      });
      openPanel('delete-dialog');
    }, 'quiet danger-text'));
    actions.append(more);
    return actions;
  }

  function initDeviceMenus() {
    const openMenu = () => $('devices').querySelector('.device-more[open]');

    function dismiss(event) {
      const more = openMenu();
      if (!more) return;
      const selected = event.type === 'click' && event.target.closest('button');
      if (selected || !more.contains(event.target)) more.open = false;
    }

    document.addEventListener('click', dismiss);
    document.addEventListener('focusin', dismiss);
    $('devices').addEventListener('keydown', event => {
      if (event.key !== 'Escape') return;
      const more = openMenu();
      if (!more) return;
      more.open = false;
      more.querySelector('summary').focus();
    });
  }

  // Background refresh changes status text without replacing focused device controls.
  function setActivity(element, peer) {
    const activity = peer.activity || {
      status: 'unavailable'
    };
    const last = activity.lastHandshake ? dateTime(activity.lastHandshake) : '';
    const status = peer.accountBlocked ? 'blocked' : !peer.enabled ? 'disabled' : activity.status;
    element.className = `device-activity small ${status === 'online' ? 'online' : 'muted'}`;
    const seen = last ? t('lastOnline', {
      date: last
    }) : '';
    if (status === 'online') element.textContent = t('online');
    else if (status === 'never') element.textContent = t('never');
    else if (status === 'offline' && seen) element.textContent = seen;
    else {
      const label = status === 'blocked' ? t('accountBlocked') : status === 'disabled' ? t('disabled') : t('unknownActivity');
      element.textContent = [label, seen].filter(Boolean).join(' · ');
    }
    element.title = t('activityHelp');
  }

  function unavailableActivity() {
    peers = peers.map(p => ({
      ...p,
      activity: {
        ...p.activity,
        status: 'unavailable'
      }
    }));
    updateActivityText();
  }

  function updateActivityText() {
    invalidateShare();
    for (const card of $('devices').children) {
      const peer = peers.find(p => p.id === card.dataset.id);
      if (peer) setActivity(card.querySelector('.device-activity'), peer);
    }
  }

  function startActivityPolling(immediate = false) {
    clearTimeout(activityTimer);
    const sequence = ++activitySequence;
    const poll = async () => {
      if (!getSession().csrf || sequence !== activitySequence) return;
      if (!document.hidden) {
        try {
          const updated = await api('/peers', 'GET', undefined, AbortSignal.timeout(8000));
          if (sequence !== activitySequence) return;
          const metadata = list => JSON.stringify(list.map(({
            activity,
            ...p
          }) => p));
          const changed = metadata(peers) !== metadata(updated);
          peers = updated;
          if (changed) render();
          else updateActivityText();
        } catch (_) {
          if (sequence === activitySequence) unavailableActivity();
        }
      }
      if (getSession().csrf && sequence === activitySequence) activityTimer = setTimeout(poll, 15000);
    };
    if (immediate) poll();
    else activityTimer = setTimeout(poll, 15000);
  }

  function edit(peer = null) {
    $('device-owner').replaceChildren(...getAccounts().map(a => new Option(`${a.login}${a.active ? '' : ' ' + t('blockedSuffix')}`, a.id)));
    $('device-owner').value = peer?.ownerId || deviceOwner || getSession().account.accountId;
    $('device-owner-field').hidden = true;
    $('device-owner').disabled = true;
    editing = peer?.id || null;
    $('device-key-fields').hidden = Boolean(peer);
    $('device-public-key').value = '';
    $('device-key-source').querySelector('[value=browser]').disabled = getSession().account.retainKeys;
    $('device-key-source').value = getSession().account.retainKeys ? 'server' : 'browser';
    updateKeySource();
    $('device-title').textContent = peer ? t('editDevice') : t('addDevice');
    $('device-name').value = peer?.name || '';
    $('device-group').value = peer?.group || 'home';
    openPanel('device-dialog');
    notify('');
    $('device-name').focus();
  }

  function clearShare() {
    clearInterval(qrTimer);
    qrTimer = null;
    clearTimeout(shareExpiryTimer);
    shareDeadline = 0;
    issuedConfig = '';
    sharePeerID = '';
    shareKeyVersion = '';
    shareNoStoredKey = false;
    $('discard-profile').hidden = true;
    $('share-storage').textContent = '';
    qrFrames.forEach(url => URL.revokeObjectURL(url));
    qrFrames = [];
    qrPart = 0;
    $('qr-controls').hidden = true;
    shareSequence++;
    $('vpn-link').value = '';
    $('qr').removeAttribute('src');
    $('download').removeAttribute('href');
    $('download').download = '';
  }

  function showQrPart(part) {
    if (!qrFrames.length) return;
    qrPart = (part + qrFrames.length) % qrFrames.length;
    $('qr').src = qrFrames[qrPart];
    $('qr-count').textContent = t('qrIndex', {
      index: qrPart + 1,
      total: qrFrames.length
    });
  }

  function pauseQr() {
    clearInterval(qrTimer);
    qrTimer = null;
    $('qr-pause').textContent = t('play');
  }

  function playQr() {
    if (qrFrames.length < 2) return;
    clearInterval(qrTimer);
    qrTimer = setInterval(() => showQrPart(qrPart + 1), 1500);
    $('qr-pause').textContent = t('pause');
  }
  async function share(peer) {
    const result = await api(`/peers/${peer.id}/export`, 'POST', {});
    showIssued(result);
  }

  function startShareExpiry(notStored) {
    shareNoStoredKey = notStored;
    shareDeadline = Date.now() + 5 * 60 * 1000;
    $('share-storage').textContent = notStored ?
      t('oneTime') :
      t('stored');
    shareExpiryTimer = setTimeout(checkShareExpiry, 5 * 60 * 1000);
  }

  function checkShareExpiry() {
    if (shareDeadline && Date.now() >= shareDeadline) {
      const noKey = shareNoStoredKey;
      closePanel('share-dialog');
      clearShare();
      notify(noKey ? t('oneTimeExpired') : t('shareExpired'), true);
      return false;
    }
    return Boolean(sharePeerID);
  }

  function invalidateShare() {
    if (!sharePeerID) return;
    const p = peers.find(p => p.id === sharePeerID);
    if (!p || p.keyVersion !== shareKeyVersion || (!shareNoStoredKey && !p.storedPrivateKey)) {
      closePanel('share-dialog');
      clearShare();
      notify(t('profileChanged'), true);
    }
  }

  function showIssued(result) {
    clearShare();
    sharePeerID = result.id;
    shareKeyVersion = result.keyVersion;
    issuedConfig = result.config;
    const routes = issuedConfig.match(/^AllowedIPs\s*=\s*(.+)$/m)?.[1].split(',').map(route => route.trim()) || [];
    $('profile-ipv6').hidden = routes.includes('::/0');
    $('profile-ipv6').textContent = (routes.some(route => route.includes(':')) ? t('noIPv6Route') : t('ipv4Profile')) + ' ' + t('ipv6Warning');
    $('share-title').textContent = t('connectNamed', {
      name: result.name
    });
    $('vpn-link').value = result.link || '';
    $('vpn-link').hidden = !result.link;
    document.querySelector('label[for="vpn-link"]').hidden = !result.link;
    $('copy-link').hidden = !result.link;
    $('download').textContent = result.link ? t('downloadConf') : t('downloadTemplate');
    $('download').href = '#';
    $('download').download = result.filename || 'awg-device.conf';
    $('qr').hidden = true;
    $('qr-error').hidden = true;
    for (const encoded of result.qrFrames || []) {
      const bytes = Uint8Array.from(atob(encoded), c => c.charCodeAt(0));
      qrFrames.push(URL.createObjectURL(new Blob([bytes], {
        type: 'image/png'
      })));
    }
    $('qr-controls').hidden = qrFrames.length < 2;
    if (qrFrames.length) {
      showQrPart(0);
      $('qr').hidden = false;
    } else $('qr-error').hidden = false;
    $('qr-help').textContent = qrFrames.length > 1 ? t('multiQr', {
      count: qrFrames.length
    }) : t('scanOrDownload');
    startShareExpiry(!result.storedPrivateKey);
    if (!result.link) {
      $('qr-error').hidden = true;
      $('qr-help').textContent = t('templateHelp');
      $('share-storage').textContent = t('externalKey');
    }
    openPanel('share-dialog');
    notify('');
    if (!window.matchMedia('(prefers-reduced-motion: reduce)').matches) playQr();
    else pauseQr();
  }

  function reissue(peer) {
    reissuing = {
      id: peer.id,
      keyVersion: peer.keyVersion
    };
    $('reissue-name').textContent = peer.name;
    $('reissue-confirm').checked = false;
    openPanel('reissue-dialog');
    notify('');
  }

  function updateKeySource() {
    const mode = $('device-key-source').value;
    $('device-save-help').hidden = Boolean(editing) || mode === 'external' || getSession().account.retainKeys;
    $('device-public-field').hidden = mode !== 'external';
    $('device-public-key').required = mode === 'external' && !editing;
    $('device-key-help').textContent = mode === 'browser' ? t('localKeys') : mode === 'external' ? t('externalTemplate') : '';
  }

  function reset() {
    clearTimeout(activityTimer);
    activitySequence++;
    peers = [];
    deviceOwner = '';
    editing = null;
    deleting = null;
    reissuing = null;
    $('reissue-confirm').checked = false;
    $('devices').replaceChildren();
    clearShare();
  }

  function update(next) {
    peers = next;
    if (!deviceOwner || !getAccounts().some(a => a.id === deviceOwner)) deviceOwner = getSession().account.accountId;
    render();
    startActivityPolling();
  }

  function init() {
    initDeviceMenus();
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && getSession().csrf) {
        unavailableActivity();
        startActivityPolling(true);
      }
    });
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) checkShareExpiry();
    });
    $('reissue-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        clearTimeout(activityTimer);
        activitySequence++;
        let result;
        try {
          result = await api(`/peers/${reissuing.id}/reissue`, 'POST', {
            keyVersion: reissuing.keyVersion,
            confirm: $('reissue-confirm').checked
          });
        } catch (error) {
          startActivityPolling();
          if (!error.status || error.status >= 500) throw new Error(t('reissueUnknown'));
          throw error;
        }
        closePanel('reissue-dialog');
        showIssued(result);
        result = null;
        await load().catch(() => notify(t('saveNow'), true));
      });
    });
    $('qr').addEventListener('error', () => {
      pauseQr();
      $('qr').hidden = true;
      $('qr-error').hidden = false;
    });
    $('qr-prev').addEventListener('click', () => {
      pauseQr();
      showQrPart(qrPart - 1);
    });
    $('qr-next').addEventListener('click', () => {
      pauseQr();
      showQrPart(qrPart + 1);
    });
    $('qr-pause').addEventListener('click', () => {
      if (qrTimer) pauseQr();
      else playQr();
    });
    $('share-dialog').addEventListener('dismiss', clearShare);
    $('share-dialog').addEventListener('before-dismiss', event => {
      if (!shareNoStoredKey || !$('vpn-link').value) return;
      event.preventDefault();
      $('discard-profile').hidden = false;
      $('keep-profile').focus();
    });
    $('keep-profile').addEventListener('click', () => {
      $('discard-profile').hidden = true;
      $('share-dialog').querySelector('.close-dialog').focus();
    });
    $('discard-confirm').addEventListener('click', () => closePanel('share-dialog'));
    $('download').addEventListener('click', event => {
      event.preventDefault();
      if ($('download').disabled || !checkShareExpiry()) return;
      const href = $('download').getAttribute('href');
      if (!href) return;
      busy($('download'), async () => {
        let blob;
        const sequence = shareSequence;
        if (issuedConfig) blob = new Blob([issuedConfig], {
          type: 'text/plain'
        });
        else {
          const response = await fetch(href, {
            credentials: 'same-origin',
            cache: 'no-store'
          });
          if (!response.ok) {
            const failure = await response.json();
            throw new Error(apiMessage(failure, t('configFailed')));
          }
          blob = await response.blob();
        }
        if (sequence !== shareSequence || !checkShareExpiry()) return;
        const url = URL.createObjectURL(blob);
        const anchor = document.createElement('a');
        anchor.href = url;
        anchor.download = $('download').download;
        document.body.append(anchor);
        anchor.click();
        anchor.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
    });
    $('copy-link').addEventListener('click', () => busy($('copy-link'), async () => {
      if (!checkShareExpiry()) return;
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText($('vpn-link').value);
        notify(t('copied'));
      } else {
        $('vpn-link').focus();
        $('vpn-link').select();
        if (document.execCommand('copy')) notify(t('copied'));
        else notify(t('copyManually'));
      }
    }));
    $('device-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const wasEditing = Boolean(editing);
        clearTimeout(activityTimer);
        activitySequence++;
        let result;
        try {
          const body = {
            name: $('device-name').value.trim(),
            group: $('device-group').value,
            ...(!editing ? {
              ownerId: $('device-owner').value
            } : {})
          };
          let privateKey = '';
          try {
            if (!editing && $('device-key-source').value !== 'server') {
              body.keySource = $('device-key-source').value;
              if (body.keySource === 'browser') {
                await localProfileReady();
                const keys = JSON.parse(awgLocalKeys());
                if (keys.error) throw new Error(t('genFailed'));
                privateKey = keys.privateKey;
                body.publicKey = keys.publicKey;
                keys.privateKey = '';
              } else body.publicKey = $('device-public-key').value.trim();
            }
            result = await api(editing ? `/peers/${editing}` : '/peers', editing ? 'PATCH' : 'POST', body);
            if (privateKey) {
              result.profile.peer.privateKey = privateKey;
              const local = JSON.parse(awgLocalProfile(JSON.stringify(result.profile)));
              result.profile.peer.privateKey = '';
              if (local.error) throw new Error(local.error === 'Invalid profile data' ? t('profileInvalid') : t('profileFailed'));
              Object.assign(result, local);
            }
            delete result.profile;
          } finally {
            privateKey = '';
          }
        } catch (error) {
          startActivityPolling();
          if (!wasEditing && (!error.status || error.status >= 500)) throw new Error(t('createUnknown'));
          throw error;
        }
        closePanel('device-dialog');
        if (wasEditing) {
          await load();
          notify(t('deviceSaved'));
        } else {
          showIssued(result);
          result = null;
          await load().catch(() => notify(t('saveNow'), true));
        }
      });
    });
    $('delete-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        await api(`/peers/${deleting}`, 'DELETE');
        closePanel('delete-dialog');
        await load();
        notify(t('deviceRemoved'));
      });
    });
    $('add').addEventListener('click', () => edit());
    $('refresh').addEventListener('click', () => busy($('refresh'), load));
    $('search').addEventListener('input', render);
    $('filter').addEventListener('change', render);
    $('my-devices').addEventListener('click', ownDevices);
    $('brand').addEventListener('click', event => {
      event.preventDefault();
      if (getSession().account && !isBusy()) ownDevices();
    });
    $('devices-back').addEventListener('click', () => busy($('devices-back'), openAccounts));
    $('device-key-source').addEventListener('change', updateKeySource);
  }
  return {
    init,
    reset,
    update,
    forAccount: accountDevices,
    clearProfile: clearShare,
    getTargetName: id => peers.find(p => p.id === id)?.name || '',
    get owner() {
      return deviceOwner;
    }
  };
}
