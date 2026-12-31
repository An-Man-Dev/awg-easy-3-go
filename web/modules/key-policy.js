import {
  t
} from './i18n.js';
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
    $('stored-key-count').textContent = t('storedCount', {
      count: result.storedKeys
    });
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
        notify(result.retain ? t('policyEnabled') : t('policyDisabled'));
      });
    });
    $('purge-keys').addEventListener('click', () => busy($('purge-keys'), async () => {
      const result = await api('/key-policy');
      if (!getSession().csrf) return;
      fillKeyPolicy(result);
      if (result.retain || !result.storedKeys) {
        notify(t('cannotPurge'), true);
        return;
      }
      $('purge-count').textContent = t('purgeCount', {
        count: result.storedKeys
      });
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
        notify(t('deletedKeys', {
          count: result.deleted
        }));
      });
    });
  }
  return {
    init,
    reset
  };
}
