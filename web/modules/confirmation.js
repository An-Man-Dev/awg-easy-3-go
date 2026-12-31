import {
  t
} from './i18n.js';
export function createConfirmation({
  getTargetName,
  notify
}) {
  const $ = id => document.getElementById(id);
  let pendingConfirmation = null;

  function cancelActionProof() {
    if (pendingConfirmation) {
      const p = pendingConfirmation;
      pendingConfirmation = null;
      clearTimeout(p.timer);
      $('action-proof').value = '';
      $('action-confirmation').close();
      p.reject(new Error(t('cancelled')));
    }
  }

  function requestActionProof(path, method, body, mode) {
    if (pendingConfirmation) return Promise.reject(new Error(t('pending')));
    const id = path.split('/')[2];
    const target = getTargetName(id);
    const labels = {
      '/keys/stored': t('confirmPurge'),
      '/key-policy': t('confirmPolicy'),
      '/settings': t('confirmRoutes'),
      '/addresses': t('confirmAddresses'),
      '/network-reapply': t('confirmReapply'),
      '/account/sessions': t('confirmSignOut')
    };
    let action = labels[path] || `${method} ${path}${target?' — '+target:''}`;
    if (path.startsWith('/peers/')) action = `${path.endsWith('/export')?t('reveal'):path.endsWith('/reissue')?t('replaceKeys'):method==='DELETE'?t('removeDevice'):t('changeDevice')} — ${target}`;
    if (path.startsWith('/accounts')) action = `${method==='DELETE'?t('deleteOrRevoke'):method==='POST'?t('createAccount'):t('changeAccount')} — ${target||body?.login||''}`;
    $('action-description').textContent = action;
    const input = $('action-proof');
    input.value = '';
    input.type = mode === 'totp' ? 'text' : 'password';
    input.autocomplete = mode === 'totp' ? 'one-time-code' : 'current-password';
    input.inputMode = mode === 'totp' ? 'numeric' : 'text';
    input.maxLength = mode === 'totp' ? 6 : 256;
    $('action-proof-label').textContent = mode === 'totp' ? t('authCode') : t('currentPassword');
    $('action-help').hidden = mode !== 'totp';
    $('action-confirmation').querySelector('.dialog-status')?.remove();
    $('action-confirmation').showModal();
    input.focus();
    return new Promise((resolve, reject) => {
      pendingConfirmation = {
        resolve,
        reject,
        mode,
        timer: setTimeout(cancelActionProof, 120000)
      };
    });
  }

  function finishActionProof() {
    const p = pendingConfirmation;
    if (!p) return;
    const value = $('action-proof').value;
    if (p.mode === 'totp' && !/^\d{6}$/.test(value)) {
      notify(t('codeLength'), true);
      return;
    }
    pendingConfirmation = null;
    clearTimeout(p.timer);
    $('action-proof').value = '';
    $('action-confirmation').close();
    p.resolve(p.mode === 'totp' ? {
      'X-Action-TOTP': value
    } : {
      'X-Action-Password-Base64': btoa(String.fromCharCode(...new TextEncoder().encode(value)))
    });
  }

  function init() {
    $('action-confirm-form').addEventListener('submit', e => {
      e.preventDefault();
      finishActionProof();
    });
    $('action-confirmation').addEventListener('cancel', event => {
      event.preventDefault();
      cancelActionProof();
    });
    $('action-close').addEventListener('click', cancelActionProof);
    $('action-cancel').addEventListener('click', cancelActionProof);
    window.addEventListener('pagehide', cancelActionProof);

  }

  return {
    init,
    cancel: cancelActionProof,
    request: requestActionProof
  };

}
