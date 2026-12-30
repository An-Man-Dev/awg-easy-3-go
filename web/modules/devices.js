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
    $('devices-title').textContent = !deviceOwner || deviceOwner === getSession().account?.accountId ? 'My devices' : `${getAccounts().find(a => a.id === deviceOwner)?.login || 'Account'} · Devices`;
    $('devices-back').hidden = !deviceOwner || deviceOwner === getSession().account?.accountId;
    const owner = getAccounts().find(a => a.id === (deviceOwner || getSession().account?.accountId));
    $('device-count').textContent = `${owned.length} / ${owner?.role === 'superadmin' ? '∞' : owner?.deviceLimit ?? '—'}`;
    $('device-count').title = 'Own devices / device limit, including disabled devices';
    $('enabled-count').textContent = owned.filter(p => p.enabled && !p.accountBlocked).length;
    const query = $('search').value.toLowerCase(),
      group = $('filter').value;
    const visible = owned.filter(p => (group === 'all' || p.group === group) && `${p.name} ${p.address4} ${p.address6 || ''}`.toLowerCase().includes(query));
    $('empty').hidden = visible.length > 0;
    $('devices').replaceChildren(...visible.map(p => {
      const card = textElement('article', '', `device-card${p.enabled ? '' : ' paused'}`);
      card.dataset.id = p.id;
      const top = textElement('div', '', 'card-top');
      top.append(textElement('span', p.group === 'home' ? 'HOME' : 'GUEST', `badge ${p.group}`), textElement('span', p.accountBlocked ? 'Account blocked' : p.enabled ? 'Enabled' : 'Disabled', 'small muted'));
      const addresses = textElement('div', '', 'device-addresses mono muted');
      addresses.append(textElement('p', p.address4));
      if (p.address6) addresses.append(textElement('p', p.address6, 'small'));
      const activity = textElement('p', '', 'device-activity small');
      setActivity(activity, p);
      card.append(top, textElement('h2', p.name), addresses, activity);
      if (!p.storedPrivateKey) card.append(textElement('p', 'Private key not stored. Reissue to get a new profile.', 'device-key-note small muted'));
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
    toggle.title = 'More actions';
    toggle.setAttribute('aria-label', `More actions for ${peer.name}`);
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

    if (peer.storedPrivateKey) actions.append(action('qr', 'Connect', () => share(peer), 'primary'));
    actions.append(action('edit', 'Edit', () => edit(peer), 'quiet', true));
    actions.append(action('power', peer.enabled ? 'Disable' : 'Enable', async () => {
      await api(`/peers/${peer.id}`, 'PATCH', {
        enabled: !peer.enabled
      });
      await load();
      notify('Device updated.');
    }, peer.enabled ? 'quiet power-on' : 'quiet muted', true));
    menu.append(action('reissue', 'Reissue profile', () => reissue(peer)));
    menu.append(action('remove', 'Remove device', () => {
      deleting = peer.id;
      $('delete-description').textContent = `Remove “${peer.name}” from your network?`;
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
    const last = activity.lastHandshake ? new Date(activity.lastHandshake).toLocaleString() : '';
    const status = peer.accountBlocked ? 'blocked' : !peer.enabled ? 'disabled' : activity.status;
    element.className = `device-activity small ${status === 'online' ? 'online' : 'muted'}`;
    element.textContent = status === 'online' ? 'Online' :
      status === 'blocked' ? `Account blocked${last ? ` · Last online: ${last}` : ''}` :
      status === 'disabled' ? `Disabled${last ? ` · Last online: ${last}` : ''}` :
      status === 'never' ? 'Never connected' :
      status === 'offline' && last ? `Last online: ${last}` :
      `Status unavailable${last ? ` · Last online: ${last}` : ''}`;
    element.title = 'Online means a handshake within the last 3 minutes, not guaranteed reachability. Dates use your local time zone.';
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
    $('device-owner').replaceChildren(...getAccounts().map(a => new Option(`${a.login}${a.active ? '' : ' (blocked)'}`, a.id)));
    $('device-owner').value = peer?.ownerId || deviceOwner || getSession().account.accountId;
    $('device-owner-field').hidden = true;
    $('device-owner').disabled = true;
    editing = peer?.id || null;
    $('device-key-fields').hidden = Boolean(peer);
    $('device-public-key').value = '';
    $('device-key-source').querySelector('[value=browser]').disabled = getSession().account.retainKeys;
    $('device-key-source').value = getSession().account.retainKeys ? 'server' : 'browser';
    updateKeySource();
    $('device-title').textContent = peer ? 'Edit device' : 'Add device';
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
    $('qr-count').textContent = `QR ${qrPart + 1} of ${qrFrames.length}`;
  }

  function pauseQr() {
    clearInterval(qrTimer);
    qrTimer = null;
    $('qr-pause').textContent = 'Play';
  }

  function playQr() {
    if (qrFrames.length < 2) return;
    clearInterval(qrTimer);
    qrTimer = setInterval(() => showQrPart(qrPart + 1), 1500);
    $('qr-pause').textContent = 'Pause';
  }
  async function share(peer) {
    const result = await api(`/peers/${peer.id}/export`, 'POST', {});
    showIssued(result);
  }

  function startShareExpiry(notStored) {
    shareNoStoredKey = notStored;
    shareDeadline = Date.now() + 5 * 60 * 1000;
    $('share-storage').textContent = notStored ?
      'Private key NOT stored. Save this profile now. Leaving this page, signing out or waiting 5 minutes discards it; recovering access then requires reissuing the profile.' :
      'Private key stored. This page clears after 5 minutes; you can export again later.';
    shareExpiryTimer = setTimeout(checkShareExpiry, 5 * 60 * 1000);
  }

  function checkShareExpiry() {
    if (shareDeadline && Date.now() >= shareDeadline) {
      const noKey = shareNoStoredKey;
      closePanel('share-dialog');
      clearShare();
      notify(noKey ? 'The one-time profile was cleared. If you did not save it, reissue the device.' : 'The connection page expired. Open Connect to export again.', true);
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
      notify('This profile changed or its stored key was deleted. Reload the device before exporting again.', true);
    }
  }

  function showIssued(result) {
    clearShare();
    sharePeerID = result.id;
    shareKeyVersion = result.keyVersion;
    issuedConfig = result.config;
    const routes = issuedConfig.match(/^AllowedIPs\s*=\s*(.+)$/m)?.[1].split(',').map(route => route.trim()) || [];
    $('profile-ipv6').hidden = routes.includes('::/0');
    $('profile-ipv6').textContent = (routes.some(route => route.includes(':')) ? 'No IPv6 default route.' : 'IPv4-only profile.') + ' IPv6 traffic may use your regular connection. Check your client’s traffic blocking settings.';
    $('share-title').textContent = `Connect ${result.name}`;
    $('vpn-link').value = result.link || '';
    $('vpn-link').hidden = !result.link;
    document.querySelector('label[for="vpn-link"]').hidden = !result.link;
    $('copy-link').hidden = !result.link;
    $('download').textContent = result.link ? 'Download .conf' : 'Download template';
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
    $('qr-help').textContent = qrFrames.length > 1 ? `Keep the AmneziaVPN scanner open for all ${qrFrames.length} QR codes.` : 'Import the connection link, scan in AmneziaVPN, or download the config.';
    startShareExpiry(!result.storedPrivateKey);
    if (!result.link) {
      $('qr-error').hidden = true;
      $('qr-help').textContent = 'Download the template and replace <YOUR_PRIVATE_KEY> with your private key before importing it.';
      $('share-storage').textContent = 'External public key: no private key was sent to the server.';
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
    $('device-key-help').textContent = mode === 'browser' ? 'The private key, configuration and QR code are generated locally. Save the profile before leaving this page.' : mode === 'external' ? 'The server stores no client private key. The download is a template, not a ready-to-import profile.' : '';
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
          if (!error.status || error.status >= 500) throw new Error('The reissue result is unknown. Refresh devices; if the new profile was not received, reissue again.');
          throw error;
        }
        closePanel('reissue-dialog');
        showIssued(result);
        result = null;
        await load().catch(() => notify('Profile issued. Save it now; the device list could not refresh.', true));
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
            throw new Error(failure.error || 'Configuration export failed');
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
        notify('Connection link copied.');
      } else {
        $('vpn-link').focus();
        $('vpn-link').select();
        if (document.execCommand('copy')) notify('Connection link copied.');
        else notify('Link selected. Use your device’s Copy command.');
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
                if (keys.error) throw new Error(keys.error);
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
              if (local.error) throw new Error(local.error);
              Object.assign(result, local);
            }
            delete result.profile;
          } finally {
            privateKey = '';
          }
        } catch (error) {
          startActivityPolling();
          if (!wasEditing && (!error.status || error.status >= 500)) throw new Error('Creation result unknown. Refresh devices before trying again. If the device exists but its profile was lost, use Reissue.');
          throw error;
        }
        closePanel('device-dialog');
        if (wasEditing) {
          await load();
          notify('Device saved.');
        } else {
          showIssued(result);
          result = null;
          await load().catch(() => notify('Profile issued. Save it now; the device list could not refresh.', true));
        }
      });
    });
    $('delete-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        await api(`/peers/${deleting}`, 'DELETE');
        closePanel('delete-dialog');
        await load();
        notify('Device removed.');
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
