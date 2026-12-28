export function createKeyPolicy({
  api,
  getSession,
  load,
  clearProfile,
  ui
}) {
  const $ = id => document.getElementById(id);
  const {
    busy,
    notify,
    openPanel,
    closePanel
  } = ui;
  let keyPolicy = null;

  function fillKeyPolicy(result) {
    keyPolicy = result;
    if (getSession().account) getSession().account.retainKeys = result.retain;
    $('retain-keys').checked = result.retain;
    $('stored-key-count').textContent = `${result.storedKeys} device private keys currently stored on this server.`;
    $('purge-offer').hidden = result.retain || result.storedKeys === 0;
  }
  async function openKeyPolicy() {
    const result = await api('/key-policy');
    if (!getSession().csrf) return;
    fillKeyPolicy(result);
    closePanel('settings-dialog');
    if ($('key-policy-dialog').hidden) openPanel('key-policy-dialog');
    notify('');
  }

  function reset() {
    keyPolicy = null;
    $('purge-confirm').checked = false;
  }

  function init() {
    $('key-policy').addEventListener('click', () => busy($('key-policy'), openKeyPolicy));
    $('key-policy-reload').addEventListener('click', () => busy($('key-policy-reload'), openKeyPolicy));
    $('key-policy-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const result = await api('/key-policy', 'PUT', {
          revision: keyPolicy.revision,
          retain: $('retain-keys').checked
        });
        fillKeyPolicy(result);
        notify(result.retain ? 'New device keys will be stored. Previously missing keys remain unavailable.' : 'Storage disabled for new and reissued keys. Existing keys are kept; you can delete them separately below.');
      });
    });
    $('purge-keys').addEventListener('click', () => busy($('purge-keys'), async () => {
      const result = await api('/key-policy');
      if (!getSession().csrf) return;
      fillKeyPolicy(result);
      if (result.retain || !result.storedKeys) {
        notify('No deletion available. Check the current policy.', true);
        return;
      }
      $('purge-count').textContent = `Delete saved private keys for all ${result.storedKeys} devices on this server?`;
      $('purge-confirm').checked = false;
      closePanel('key-policy-dialog');
      openPanel('purge-dialog');
      notify('');
    }));
    $('purge-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        clearProfile();
        const result = await api('/keys/stored', 'DELETE', {
          revision: keyPolicy.revision,
          deleteVersion: keyPolicy.deleteVersion,
          confirm: $('purge-confirm').checked
        });
        closePanel('purge-dialog');
        await load();
        notify(`${result.deleted} stored private keys deleted. Existing tunnels continue working.`);
      });
    });
  }
  return {
    init,
    reset
  };
}
