export function createConfirmation({
  getCurrentPanel,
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
      $('action-confirmation').hidden = true;
      p.reject(new Error('Action cancelled.'));
    }
  }

  function requestActionProof(path, method, body, mode) {
    if (pendingConfirmation) return Promise.reject(new Error('Another confirmation is already pending.'));
    const previous = getCurrentPanel();
    const id = path.split('/')[2];
    const target = getTargetName(id);
    const labels = {
      '/keys/stored': 'Delete stored client private keys',
      '/key-policy': 'Change client key storage policy',
      '/settings': 'Change DNS servers or VPN routes (AllowedIPs) for future profile exports',
      '/addresses': 'Change VPN/panel addresses',
      '/network-reapply': 'Reapply the saved VPN configuration',
      '/account/sessions': 'Sign out all your sessions'
    };
    let action = labels[path] || `${method} ${path}${target?' — '+target:''}`;
    if (path.startsWith('/peers/')) action = `${path.endsWith('/export')?'Reveal private configuration':path.endsWith('/reissue')?'Replace device keys':method==='DELETE'?'Remove device':'Change device'} — ${target}`;
    if (path.startsWith('/accounts')) action = `${method==='DELETE'?'Delete account or revoke sessions':method==='POST'?'Create account':'Change account, credentials or permissions'} — ${target||body?.login||''}`;
    $('action-description').textContent = action;
    const input = $('action-proof');
    input.value = '';
    input.type = mode === 'totp' ? 'text' : 'password';
    input.autocomplete = mode === 'totp' ? 'one-time-code' : 'current-password';
    input.inputMode = mode === 'totp' ? 'numeric' : 'text';
    input.maxLength = mode === 'totp' ? 6 : 256;
    $('action-proof-label').textContent = mode === 'totp' ? 'Authenticator code' : 'Current password';
    // Keep the underlying form intact until the pending request is confirmed or cancelled.
    $(previous).hidden = true;
    $('action-confirmation').hidden = false;
    input.focus();
    return new Promise((resolve, reject) => {
      pendingConfirmation = {
        resolve,
        reject,
        previous,
        mode,
        timer: setTimeout(() => finishActionProof(false), 120000)
      };
    });
  }

  function finishActionProof(accept) {
    const p = pendingConfirmation;
    if (!p) return;
    const value = $('action-proof').value;
    if (accept && p.mode === 'totp' && !/^\d{6}$/.test(value)) {
      notify('Enter a six-digit authenticator code.', true);
      return;
    }
    pendingConfirmation = null;
    clearTimeout(p.timer);
    $('action-proof').value = '';
    $('action-confirmation').hidden = true;
    $(p.previous).hidden = false;
    if (!accept) {
      p.reject(new Error('Action cancelled.'));
      return;
    }
    p.resolve(p.mode === 'totp' ? {
      'X-Action-TOTP': value
    } : {
      'X-Action-Password-Base64': btoa(String.fromCharCode(...new TextEncoder().encode(value)))
    });
  }

  function init() {
    $('action-confirm-form').addEventListener('submit', e => {
      e.preventDefault();
      finishActionProof(true);
    });
    $('action-cancel').addEventListener('click', () => finishActionProof(false));
    window.addEventListener('pagehide', cancelActionProof);

  }

  return {
    init,
    cancel: cancelActionProof,
    request: requestActionProof
  };

}
