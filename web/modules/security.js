export function createSecurity({
  api,
  getSession,
  setCSRF,
  signedOut,
  load,
  openAccounts,
  ui
}) {
  const $ = id => document.getElementById(id);
  const {
    busy,
    notify,
    openPanel,
    closePanel
  } = ui;
  async function openPassword() {
    const status = await api('/account/totp');
    $('password-mfa-field').hidden = !status.enabled;
    $('password-mfa').required = status.enabled;
    closePanel('settings-dialog');
    $('password-form').reset();
    configureSecurityFields();
    openPanel('password-dialog');
    notify('');
    $(getSession().account.totpEnabled ? 'password-mfa' : 'current-password').focus();
  }
  let setupQR = '',
    setupTimer = null,
    recoveryTimer = null,
    setupPending = false,
    resetTOTPAccount = null;

  function resetLoginStep() {
    $('login-form').hidden = false;
    $('login-mfa-form').hidden = true;
    $('login-code').value = '';
  }

  function clearSetup() {
    clearTimeout(setupTimer);
    setupTimer = null;
    if (setupQR) URL.revokeObjectURL(setupQR);
    setupQR = '';
    setupPending = false;
    $('totp-qr').removeAttribute('src');
    $('totp-secret').value = '';
    $('totp-confirm-form').reset();
  }

  function clearMFASecrets() {
    clearSetup();
    clearTimeout(recoveryTimer);
    recoveryTimer = null;
    resetTOTPAccount = null;
    $('recovery-codes').value = '';
    $('login-code').value = '';
    for (const id of ['totp-start-form', 'totp-manage-form', 'admin-totp-form']) $(id).reset();
  }
  async function openSecurity() {
    const status = await api('/account/totp');
    $('totp-status').textContent = status.enabled ? `Enabled · ${status.recoveryRemaining} unused recovery codes` : 'Two-factor is off. An authenticator adds a second step after your password.';
    $('totp-start-form').reset();
    $('totp-manage-form').reset();
    $('totp-start-form').hidden = status.enabled;
    $('totp-manage-form').hidden = !status.enabled;
    configureSecurityFields();
    openPanel('security-dialog');
    notify('');
  }

  function showRecoveryCodes(codes) {
    $('recovery-codes').value = codes.join('\n');
    openPanel('recovery-dialog');
    notify('');
    recoveryTimer = setTimeout(() => {
      closePanel('recovery-dialog');
      notify('Recovery codes cleared from this page. Generate a new set if you did not save them.');
    }, 300000);
  }
  async function openAdminTOTP(target) {
    const own = await api('/account/totp');
    resetTOTPAccount = target;
    $('admin-totp-form').reset();
    $('admin-totp-target').textContent = `Reset two-factor for “${target.login}”?`;
    $('admin-totp-code-field').hidden = !own.enabled;
    $('admin-totp-code').required = own.enabled;
    configureSecurityFields();
    closePanel('accounts-dialog');
    openPanel('admin-totp-dialog');
    notify('');
  }

  function configureSecurityFields() {
    const enabled = getSession().account.totpEnabled;
    for (const id of ['current-password', 'totp-password', 'admin-totp-password', 'transfer-export-password', 'transfer-import-password']) {
      const el = $(id);
      el.hidden = enabled;
      el.disabled = enabled;
      el.required = !enabled;
      el.value = '';
      document.querySelector(`label[for="${id}"]`).hidden = enabled;
    }
    for (const id of ['password-mfa', 'totp-code', 'admin-totp-code', 'transfer-export-code', 'transfer-import-code']) {
      const el = $(id);
      el.required = enabled;
      el.disabled = !enabled;
      el.hidden = !enabled;
      const label = document.querySelector(`label[for="${id}"]`);
      if (label) label.hidden = !enabled;
    }
  }

  function init() {
    $('own-password').addEventListener('click', () => busy($('own-password'), openPassword));
    $('password-dialog').addEventListener('close', () => $('password-form').reset());
    $('password-form').addEventListener('submit', event => {
      event.preventDefault();
      const passwordBytes = new TextEncoder().encode($('new-password').value).length;
      if (passwordBytes < 12 || passwordBytes > 256) {
        notify('Password must contain 12 to 256 bytes.', true);
        return;
      }
      if ($('new-password').value !== $('confirm-password').value) {
        notify('New passwords do not match.', true);
        return;
      }
      busy(event.submitter, async () => {
        await api('/account/password', 'PUT', {
          currentPassword: $('current-password').value,
          newPassword: $('new-password').value,
          confirmPassword: $('confirm-password').value,
          code: $('password-mfa').value.trim()
        });
        signedOut();
        notify('Password changed. Sign in with your new password.');
        $('password').focus();
      });
    });
    $('login-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const result = await api('/login', 'POST', {
          login: $('login-name').value.trim(),
          password: $('password').value
        });
        $('password').value = '';
        notify('');
        if (result.mfaRequired) {
          setCSRF('');
          $('login-form').hidden = true;
          $('login-mfa-form').hidden = false;
          $('login-code').value = '';
          $('login-code').focus();
          return;
        }
        setCSRF(result.csrf);
        resetLoginStep();
        await load();
      });
    });
    $('logout').addEventListener('click', () => busy($('logout'), async () => {
      await api('/logout', 'POST');
      signedOut();
      notify('Signed out.');
    }));
    $('login-back').addEventListener('click', () => {
      resetLoginStep();
      notify('');
      $('password').focus();
    });
    $('login-mfa-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const code = $('login-code').value.trim();
        $('login-code').value = '';
        const result = await api('/login/verify', 'POST', {
          code
        });
        setCSRF(result.csrf);
        resetLoginStep();
        notify('');
        await load();
      });
    });
    $('security').addEventListener('click', () => busy($('security'), openSecurity));
    $('security-dialog').addEventListener('close', () => {
      $('totp-start-form').reset();
      $('totp-manage-form').reset();
    });
    $('totp-start-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const password = $('totp-start-password').value;
        $('totp-start-password').value = '';
        const result = await api('/account/totp/setup', 'POST', {
          password
        });
        clearMFASecrets();
        setupPending = true;
        $('totp-secret').value = result.secret;
        setupQR = URL.createObjectURL(new Blob([Uint8Array.from(atob(result.qr), c => c.charCodeAt(0))], {
          type: 'image/png'
        }));
        $('totp-qr').src = setupQR;
        closePanel('security-dialog');
        openPanel('totp-setup-dialog');
        notify('');
        $('totp-confirm-code').focus();
        setupTimer = setTimeout(() => {
          closePanel('totp-setup-dialog');
          notify('Authenticator setup expired. Start again.');
        }, result.expiresIn * 1000);
      });
    });
    $('totp-setup-dialog').addEventListener('close', () => {
      const cancel = setupPending;
      clearSetup();
      if (cancel && getSession().csrf) api('/account/totp/setup', 'DELETE').catch(() => {});
    });
    $('totp-confirm-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const code = $('totp-confirm-code').value;
        $('totp-confirm-code').value = '';
        const result = await api('/account/totp/confirm', 'POST', {
          code
        });
        setupPending = false;
        closePanel('totp-setup-dialog');
        // close is asynchronous; clear setup material before displaying recovery codes.
        clearMFASecrets();
        showRecoveryCodes(result.recoveryCodes);
        await load();
      });
    });
    $('recovery-dialog').addEventListener('close', () => {
      clearTimeout(recoveryTimer);
      recoveryTimer = null;
      $('recovery-codes').value = '';
    });
    $('recovery-done').addEventListener('click', () => closePanel('recovery-dialog'));
    $('recovery-download').addEventListener('click', () => {
      const value = $('recovery-codes').value;
      if (!value) return;
      const url = URL.createObjectURL(new Blob([`AWG Panel recovery codes\nAccount: ${getSession().account.login}\nEach code works once, together with your password.\n\n${value}\n`], {
        type: 'text/plain'
      }));
      const link = document.createElement('a');
      link.href = url;
      link.download = 'awg-recovery-codes.txt';
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
    $('totp-manage-form').addEventListener('submit', event => {
      event.preventDefault();
      const disable = event.submitter.value === 'disable';
      busy(event.submitter, async () => {
        const password = $('totp-password').value,
          code = $('totp-code').value.trim();
        $('totp-password').value = '';
        $('totp-code').value = '';
        const result = await api(`/account/totp${disable ? '' : '/recovery-codes'}`, disable ? 'DELETE' : 'POST', {
          password,
          code,
          confirm: $('totp-manage-confirm').checked
        });
        closePanel('security-dialog');
        if (disable) notify('Two-factor disabled. Other sessions signed out.');
        else showRecoveryCodes(result.recoveryCodes);
        await load();
      });
    });
    $('sessions-revoke').addEventListener('click', () => busy($('sessions-revoke'), async () => {
      await api('/account/sessions', 'DELETE');
      signedOut();
      notify('All your sessions have been signed out.');
    }));
    $('admin-totp-dialog').addEventListener('close', () => {
      $('admin-totp-form').reset();
      resetTOTPAccount = null;
    });
    $('admin-totp-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const password = $('admin-totp-password').value,
          code = $('admin-totp-code').value.trim();
        $('admin-totp-password').value = '';
        $('admin-totp-code').value = '';
        await api(`/accounts/${resetTOTPAccount.id}/totp`, 'DELETE', {
          password,
          code,
          confirm: $('admin-totp-confirm').checked
        });
        closePanel('admin-totp-dialog');
        await load();
        await openAccounts();
        notify('Second factor reset. Account sessions signed out; the owner can enroll again.');
      });
    });
  }
  return {
    init,
    clear: clearMFASecrets,
    resetLogin: resetLoginStep,
    configureFields: configureSecurityFields,
    openAdminTOTP
  };
}
