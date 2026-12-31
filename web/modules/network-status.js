import {
  t,
  dateTime
} from './i18n.js';
export function createNetworkStatus({
  getSession,
  api,
  busy,
  notify
}) {
  const $ = id => document.getElementById(id);
  let networkTimer = null,
    networkAbort = null,
    networkSequence = 0,
    networkChanges = 0;

  function stopNetworkPolling() {
    clearTimeout(networkTimer);
    networkTimer = null;
    networkSequence++;
    networkAbort?.abort();
    networkAbort = null;
  }

  function renderNetworkStatus(status) {
    if (!getSession().csrf || getSession().account?.role !== 'superadmin') return;
    $('network-status').hidden = false;
    const state = networkChanges ? 'applying' : status.state;
    const labels = {
      applied: t('applied'),
      applying: t('applying'),
      error: status.restarting ? t('restarting') : t('networkFailed'),
      unknown: t('networkUnknown')
    };
    const warning = $('network-warning');
    warning.hidden = state !== 'error';
    if (!warning.hidden && $('network-warning-text').textContent !== labels.error) {
      $('network-warning-text').textContent = labels.error;
    }
    const statusText = $('network-status-text');
    statusText.textContent = labels[state] || labels.unknown;
    statusText.className = state === 'error' ? 'danger-text' : '';
    $('network-reapply').disabled = state === 'applying' || status.restarting || !$('network-reapply-confirm').checked;
    const details = [];
    if (status.lastApplied && !status.lastApplied.startsWith('0001')) details.push(t('lastApplied') + ' ' + dateTime(status.lastApplied));
    if (status.lastFailure && !status.lastFailure.startsWith('0001')) details.push(t('lastFailure') + ' ' + dateTime(status.lastFailure));
    if (state === 'error') details.push(status.restarting ? t('waitRestart') : t('retryNetwork'));
    if (state === 'unknown') details.push(t('unknownNetwork'));
    $('network-status-detail').textContent = details.join(' · ');
  }
  async function pollNetworkStatus() {
    if (!getSession().csrf || getSession().account?.role !== 'superadmin' || networkAbort) return;
    const sequence = networkSequence,
      controller = new AbortController();
    networkAbort = controller;
    const timeout = setTimeout(() => controller.abort(), 4000);
    try {
      const result = await api('/network-status', 'GET', undefined, controller.signal);
      if (sequence === networkSequence) renderNetworkStatus(result);
    } catch {
      if (sequence === networkSequence) renderNetworkStatus({
        state: 'unknown'
      });
    } finally {
      clearTimeout(timeout);
      if (networkAbort === controller) networkAbort = null;
    }
  }

  function startNetworkPolling() {
    stopNetworkPolling();
    if (getSession().account?.role !== 'superadmin') return;
    const sequence = networkSequence;
    const tick = async () => {
      await pollNetworkStatus();
      if (sequence === networkSequence && getSession().csrf) networkTimer = setTimeout(tick, 10000);
    };
    void tick();
  }

  function init() {
    $('settings-dialog').addEventListener('close', () => {
      $('network-reapply-options').open = false;
      $('network-reapply-confirm').checked = false;
      $('network-reapply').disabled = true;
    });
    $('network-reapply-confirm').addEventListener('change', () => {
      void pollNetworkStatus();
    });
    $('network-reapply').addEventListener('click', () => busy($('network-reapply'), async () => {
      if (!$('network-reapply-confirm').checked) throw new Error(t('confirmInterruption'));
      try {
        const result = await api('/network-reapply', 'POST', {
          confirm: true
        });
        renderNetworkStatus(result);
        notify(t('reapplied'));
      } finally {
        $('network-reapply-confirm').checked = false;
        $('network-reapply-options').open = false;
        void pollNetworkStatus();
      }
    }).finally(() => {
      if (!$('network-reapply-confirm').checked) $('network-reapply').disabled = true;
    }));

  }

  function changeStarted() {
    networkChanges++;
    renderNetworkStatus({
      state: 'applying'
    });
  }

  function changeEnded() {
    networkChanges--;
    if (getSession().csrf && getSession().account?.role === 'superadmin') void pollNetworkStatus();
  }
  return {
    init,
    start: startNetworkPolling,
    stop: stopNetworkPolling,
    changeStarted,
    changeEnded
  };

}
