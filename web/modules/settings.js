export function createSettings({
  api,
  getSession,
  signedOut,
  showServerName,
  ui
}) {
  const $ = id => document.getElementById(id);
  const {
    busy,
    notify,
    openPanel,
    closePanel
  } = ui;
  let settingsRevision = null,
    settingsSequence = 0,
    addressesRevision = null;

  function fillSettings(settings) {
    settingsRevision = settings.revision;
    $('settings-name').value = settings.serverName;
    $('settings-dns1').value = settings.client.dns[0];
    $('settings-dns2').value = settings.client.dns[1] || '';
    $('settings-mtu').value = settings.client.mtu;
    $('settings-keepalive').value = settings.client.persistentKeepalive;
    $('settings-routes').value = settings.client.allowedIPs.join('\n');
    $('settings-ipv6-note').hidden = getSession().account.ipv6;
  }
  async function openSettings() {
    const sequence = ++settingsSequence;
    const settings = await api('/settings');
    if (!getSession().csrf || sequence !== settingsSequence) return;
    fillSettings(settings);
    if ($('settings-dialog').hidden) openPanel('settings-dialog');
    notify('');
    $('settings-name').focus();
  }
  async function openAddresses() {
    const result = await api('/addresses');
    if (!getSession().csrf) return;
    addressesRevision = result.revision;
    $('vpn-host').value = result.vpnHost;
    $('panel-origin').value = result.panelOrigin;
    $('addresses-confirm').checked = false;
    closePanel('settings-dialog');
    if ($('addresses-dialog').hidden) openPanel('addresses-dialog');
    notify('');
    $('vpn-host').focus();
  }

  function reset() {
    settingsSequence++;
    settingsRevision = null;
    addressesRevision = null;
    $('settings-form').reset();
    $('addresses-form').reset();
  }

  function init() {
    $('settings').addEventListener('click', () => busy($('settings'), openSettings));
    $('network-settings').addEventListener('click', () => busy($('network-settings'), async () => {
      if ($('settings-dialog').hidden) await openSettings();
      if ($('settings-dialog').hidden) return;
      const summary = $('network-reapply-options').querySelector('summary');
      summary.focus();
      summary.scrollIntoView({
        block: 'center'
      });
    }));
    $('settings-reload').addEventListener('click', () => busy($('settings-reload'), openSettings));
    $('settings-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const dns = [$('settings-dns1').value.trim(), $('settings-dns2').value.trim()].filter(Boolean);
        const settings = await api('/settings', 'PUT', {
          revision: settingsRevision,
          serverName: $('settings-name').value.trim(),
          client: {
            dns,
            mtu: Number($('settings-mtu').value),
            persistentKeepalive: Number($('settings-keepalive').value),
            allowedIPs: $('settings-routes').value.split(/[\s,]+/).filter(Boolean)
          }
        });
        fillSettings(settings);
        showServerName(settings.serverName);
        notify('Export defaults saved. Update existing client profiles only if you want them to use the new DNS, MTU, keepalive or routes. Server name changes do not require reconnecting.');
      });
    });
    $('change-addresses').addEventListener('click', () => busy($('change-addresses'), openAddresses));
    $('addresses-reload').addEventListener('click', () => busy($('addresses-reload'), openAddresses));
    $('addresses-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const next = await api('/addresses', 'PUT', {
          revision: addressesRevision,
          vpnHost: $('vpn-host').value.trim(),
          panelOrigin: $('panel-origin').value.trim()
        });
        signedOut();
        notify(`Addresses saved. Sign in again${next.panelOrigin ? ` at ${next.panelOrigin}` : ' through your VPN or local panel address'}. Update the Endpoint in existing client profiles only if the VPN domain/IP changed; changing the panel address alone does not affect VPN profiles.`);
      });
    });
  }
  return {
    init,
    reset
  };
}
