export function createTransfer({
  api,
  getSession,
  configureSecurityFields,
  signedOut,
  ui
}) {
  const $ = id => document.getElementById(id);
  const {
    busy,
    notify,
    openPanel,
    closePanel,
    textElement
  } = ui;
  let transferPending = null,
    transferTimer = null,
    transferSequence = 0,
    transferInspection = null;
  let accountChoices = [],
    deviceChoices = [];
  const fullImportDescription = $('transfer-import-description').textContent;

  function updateImportMode() {
    $('transfer-import-description').textContent = $('transfer-import-mode').value === 'selected' ?
      'Import only selected settings, accounts and devices. Unselected data stays unchanged. Inspect the archive, resolve conflicts, then review and confirm the plan. Use the external panel address.' :
      fullImportDescription;
  }

  function clearTransferPreview() {
    transferPending = null;
    clearTimeout(transferTimer);
    $('transfer-confirm-form').hidden = true;
    $('transfer-confirm').checked = false;
    $('transfer-summary').replaceChildren();
  }

  function clearTransferSecrets() {
    transferSequence++;
    clearTransferPreview();
    clearTransferSelection();
    $('transfer-export-form').reset();
    $('transfer-import-form').reset();
    updateImportMode();
    $('transfer-generate').hidden = true;
  }

  function downloadTransfer(blob, name) {
    const url = URL.createObjectURL(blob),
      link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function clearTransferSelection() {
    transferInspection = null;
    accountChoices = [];
    deviceChoices = [];
    $('transfer-selection-form').hidden = true;
    $('transfer-selection-form').reset();
    for (const id of ['transfer-selection-settings', 'transfer-selection-accounts', 'transfer-selection-devices']) $(id).replaceChildren();
  }

  function showTransferPlan(result, archive, selection) {
    clearTimeout(transferTimer);
    transferPending = {
      archive,
      ticket: result.ticket,
      ...(selection ? {
        selection
      } : {})
    };
    const s = result.summary,
      current = result.current;
    const lines = [`Current server: ${current.serverName} · Accounts: ${current.accounts} · Devices: ${current.devices} · Saved client keys: ${current.storedKeys}`,
      `Current addresses: VPN ${current.vpnHost} · Panel ${current.panelOrigin || "VPN access only"}`,
      selection ? "Selective import: unselected data and local activity history are preserved. Only explicitly selected credentials are imported. Compatible saved keys are kept when the archive has none; discarding incompatible keys requires explicit permission." : "Full replacement: settings, account quotas, server keys, passwords, TOTP and recovery codes come from the archive. Existing saved client keys are removed even if the archive excludes them.",
      "VPN connections may be interrupted. Existing profiles work only with compatible server/device keys, addresses and AWG parameters. All sessions are signed out.",
      ...(result.plan?.changes || []), ...(result.plan?.warnings || []),
      `Incoming server: ${s.serverName}`, `Created: ${new Date(s.createdAt).toLocaleString()}`, `VPN: ${s.vpnHost}`,
      `Panel: ${s.panelOrigin || 'VPN access only'}`, `Superadministrator: ${s.superadminLogin}`,
      `Accounts: ${s.accounts} · Devices: ${s.devices} · TOTP accounts: ${s.totpAccounts}`,
      selection ? `Saved client keys after import: ${s.storedKeys}. Import incoming keys: ${selection.clientKeys ? 'yes, when available' : 'no'}.` : `Saved client private keys: ${s.storedKeys} (${s.clientKeysIncluded ? 'included when available' : 'excluded'})`,
      `Storage for new client keys: ${s.retainKeys ? 'enabled' : 'disabled'}`
    ];
    $('transfer-summary').replaceChildren(...lines.map(line => textElement('p', line)));
    for (const [title, inventory] of [
        [selection ? 'Current objects' : 'Current objects — replaced or removed', result.currentInventory],
        ['Result after import', result.resultInventory || result.incomingInventory]
      ]) {
      const details = document.createElement('details');
      details.append(textElement('summary', title));
      for (const a of inventory.accounts) details.append(textElement('p', `${a.login} · ${a.role} · ${a.enabled === "true" ? "Enabled" : "Blocked"} · Device limit: ${a.role === "superadmin" ? "Unlimited" : a.deviceLimit} · Manager: ${inventory.accounts.find(m=>m.id===a.managerId)?.login || "—"} · ${a.id}`, 'small'));
      for (const a of inventory.accounts) {
        const count = inventory.devices.filter(d => d.ownerId === a.id).length;
        if (a.role !== 'superadmin' && count > Number(a.deviceLimit)) details.append(textElement('p', `${a.login}: ${count} devices exceed the limit of ${a.deviceLimit}. Existing devices stay; adding more is blocked.`, 'small'));
      }
      for (const d of inventory.devices) {
        const owner = inventory.accounts.find(a => a.id === d.ownerId);
        details.append(textElement('p', `${d.name} · ${owner?.login || d.ownerId} · ${d.group} · ${d.enabled === "true" ? "Enabled" : "Disabled"} · 10.8.0.${d.slot} · ${d.id}`, 'small'));
      }
      $('transfer-summary').append(details);
    }
    $('transfer-confirm-form').hidden = false;
    $('transfer-confirm-label').textContent = selection ? 'Apply only the selected changes shown above and sign out all sessions.' : 'Replace this installation with the configuration above and sign out all sessions.';
    transferTimer = setTimeout(() => {
      clearTransferSecrets();
      notify('Import preview expired. Select the file and preview again.');
    }, result.expiresIn * 1000);
    $('transfer-summary').scrollIntoView({
      block: 'nearest'
    });
  }

  function importSelect(label, options) {
    const wrapper = textElement('label', label),
      input = document.createElement('select');
    for (const [value, text] of options) {
      const option = textElement('option', text);
      option.value = value;
      input.append(option);
    }
    wrapper.append(input);
    return {
      wrapper,
      input
    };
  }

  function importCheck(label) {
    const wrapper = textElement('label', '', 'confirmation'),
      input = document.createElement('input');
    input.type = 'checkbox';
    wrapper.append(input, document.createTextNode(label));
    return {
      wrapper,
      input
    };
  }

  function renderTransferSelection(result) {
    clearTransferSelection();
    // Inspection data stays in memory only until expiry or leaving this section.
    const settings = [
      ['serverName', 'Server name'],
      ['dns', 'DNS'],
      ['mtu', 'MTU'],
      ['keepalive', 'Keepalive'],
      ['routes', 'Client routes'],
      ['vpnHost', 'VPN domain/IP'],
      ['panelOrigin', 'Panel address'],
      ['keyPolicy', 'Key storage policy'],
      ['serverKeys', 'Server keys (all devices)'],
      ['awgProfile', 'AWG profile (all devices)']
    ];
    for (const [key, label] of settings) {
      const field = importCheck(label);
      field.input.value = key;
      $('transfer-selection-settings').append(field.wrapper);
    }
    const existing = result.currentInventory;
    for (const a of result.incomingInventory.accounts) {
      const row = textElement('div', '', 'account-row');
      row.append(textElement('strong', `${a.login} · ${a.role} · Device limit: ${a.role === "superadmin" ? "Unlimited" : a.deviceLimit}`));
      const action = importSelect('Action', [
        ['skip', 'Skip'],
        ['add', 'Add'],
        ['replace', 'Replace target'],
        ['map', 'Map without changing target']
      ]);
      const targets = existing.accounts.filter(x => x.role === a.role);
      const target = importSelect('Target account', []);
      const matched = existing.accounts.find(x => x.id === a.id) || existing.accounts.find(x => x.login === a.login && x.role === a.role);
      if (matched) target.input.value = matched.id;
      const login = document.createElement('input');
      login.value = a.login;
      login.maxLength = 64;
      const loginLabel = textElement('label', 'Imported login');
      loginLabel.append(login);
      const password = importCheck('Import password'),
        totp = importCheck('Import TOTP and recovery codes (absence disables TOTP)');
      const updateFields = () => {
        const mode = action.input.value;
        target.input.disabled = !['replace', 'map'].includes(mode);
        if (!target.input.disabled && !target.input.options.length) {
          for (const x of targets) {
            const option = textElement('option', x.login);
            option.value = x.id;
            target.input.append(option);
          }
          if (matched) target.input.value = matched.id;
        }
        login.disabled = password.input.disabled = totp.input.disabled = ['skip', 'map'].includes(mode);
      };
      action.input.addEventListener('change', updateFields);
      updateFields();
      row.append(action.wrapper, target.wrapper, loginLabel, password.wrapper, totp.wrapper);
      $('transfer-selection-accounts').append(row);
      accountChoices.push({
        id: a.id,
        action: action.input,
        target: target.input,
        login,
        password: password.input,
        totp: totp.input
      });
    }
    for (const d of result.incomingInventory.devices) {
      const row = textElement('div', '', 'account-row');
      const owner = result.incomingInventory.accounts.find(a => a.id === d.ownerId);
      row.append(textElement('strong', `${d.name} · ${owner?.login || d.ownerId}`));
      const action = importSelect('Action', [
        ['skip', 'Skip'],
        ['add', 'Add'],
        ['replace', 'Replace target']
      ]);
      const target = importSelect('Target device', existing.devices.map(x => [x.id, x.name]));
      if (existing.devices.some(x => x.id === d.id)) target.input.value = d.id;
      const slot = document.createElement('input');
      slot.type = 'number';
      slot.min = '2';
      slot.max = '254';
      slot.value = d.slot;
      const slotLabel = textElement('label', 'VPN address slot');
      slotLabel.append(slot);
      row.append(action.wrapper, target.wrapper, slotLabel);
      $('transfer-selection-devices').append(row);
      deviceChoices.push({
        id: d.id,
        action: action.input,
        target: target.input,
        slot
      });
    }
    $('transfer-selection-form').hidden = false;
  }

  function init() {
    $('transfer-import-mode').addEventListener('change', updateImportMode);
    $('transfer').addEventListener('click', () => busy($('transfer'), async () => {
      clearTransferSecrets();
      const sequence = transferSequence;
      const info = await api('/transfer');
      if (!getSession().csrf || sequence !== transferSequence) return;
      const r = info.requirements;
      $('transfer-requirements').textContent = `This server: ${r.protocol}, UDP ${r.udpPort}, panel ${r.panelPort}, ${r.ipv6 ? 'IPv4 + IPv6' : 'IPv4 only'}.`;
      $('transfer-import-form').hidden = !info.importAvailable;
      $('transfer-unavailable').hidden = info.importAvailable;
      configureSecurityFields();
      closePanel('settings-dialog');
      openPanel('transfer-dialog');
    }));
    $('transfer-dialog').addEventListener('close', clearTransferSecrets);
    $('transfer-mode').addEventListener('change', () => {
      $('transfer-export-secret').value = '';
      $('transfer-generate').hidden = $('transfer-mode').value !== 'key';
    });
    $('transfer-generate').addEventListener('click', () => {
      const bytes = crypto.getRandomValues(new Uint8Array(32));
      const key = btoa(String.fromCharCode(...bytes));
      bytes.fill(0);
      $('transfer-export-secret').value = key;
      downloadTransfer(new Blob([key + '\n'], {
        type: 'text/plain'
      }), 'awg-archive-key.txt');
      notify('Key generated. Store the downloaded key separately from the archive.');
    });
    $('transfer-export-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        const sequence = transferSequence;
        const response = await fetch('/api/transfer/export', {
          method: 'POST',
          credentials: 'same-origin',
          cache: 'no-store',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRF-Token': getSession().csrf
          },
          body: JSON.stringify({
            includeClientKeys: $('transfer-keys').checked,
            mode: $('transfer-mode').value,
            secret: $('transfer-export-secret').value,
            currentPassword: $('transfer-export-password').value,
            code: $('transfer-export-code').value
          })
        });
        $('transfer-export-password').value = '';
        $('transfer-export-code').value = '';
        if (!response.ok) {
          const data = await response.json();
          if (response.status === 401) signedOut();
          throw new Error(data.error || 'Export failed');
        }
        const blob = await response.blob();
        if (!getSession().csrf || sequence !== transferSequence) return;
        downloadTransfer(blob, 'awg-configuration.awgbackup');
        $('transfer-export-secret').value = '';
        notify('Encrypted archive downloaded. Keep its password or key for import.');
      });
    });
    for (const id of ['transfer-file', 'transfer-import-secret', 'transfer-import-password', 'transfer-import-code', 'transfer-import-mode']) {
      $(id).addEventListener('input', () => {
        transferSequence++;
        clearTransferPreview();
        clearTransferSelection();
      });
    }
    $('transfer-import-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        clearTransferPreview();
        const sequence = ++transferSequence,
          file = $('transfer-file').files[0];
        if (!file || file.size > 8 * 1024 * 1024) throw new Error('Choose an encrypted archive no larger than 8 MiB.');
        const bytes = new Uint8Array(await file.arrayBuffer());
        let binary = '';
        for (let i = 0; i < bytes.length; i += 8192) binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
        const archive = btoa(binary);
        bytes.fill(0);
        binary = '';
        if (sequence !== transferSequence || !getSession().csrf) return;
        const selected = $('transfer-import-mode').value === 'selected';
        const result = await api(selected ? '/transfer/inspect' : '/transfer/preview', 'POST', {
          archive,
          secret: $('transfer-import-secret').value,
          currentPassword: $('transfer-import-password').value,
          code: $('transfer-import-code').value
        });
        $('transfer-import-password').value = '';
        $('transfer-import-code').value = '';
        if (sequence !== transferSequence || !getSession().csrf) return;
        if (selected) {
          renderTransferSelection(result);
          transferInspection = {
            archive,
            ticket: result.ticket
          };
          transferTimer = setTimeout(() => {
            clearTransferSecrets();
            notify('Archive inspection expired. Inspect again.');
          }, result.expiresIn * 1000);
        } else showTransferPlan(result, archive, null);
      });
    });
    $('transfer-selection-form').addEventListener('input', () => {
      transferSequence++;
      transferPending = null;
      $('transfer-confirm-form').hidden = true;
      $('transfer-confirm').checked = false;
      $('transfer-summary').replaceChildren();
    });
    $('transfer-selection-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        if (!transferInspection) throw new Error('Inspect the archive again.');
        const sequence = ++transferSequence,
          inspected = transferInspection;
        const selection = {
          settings: [...$('transfer-selection-settings').querySelectorAll('input:checked')].map(x => x.value),
          accounts: accountChoices.filter(x => x.action.value !== 'skip').map(x => ({
            id: x.id,
            action: x.action.value,
            targetId: x.action.value === 'add' ? '' : x.target.value,
            login: x.action.value === 'map' ? '' : x.login.value,
            password: x.action.value === 'map' ? false : x.password.checked,
            totp: x.action.value === 'map' ? false : x.totp.checked
          })),
          devices: deviceChoices.filter(x => x.action.value !== 'skip').map(x => ({
            id: x.id,
            action: x.action.value,
            targetId: x.action.value === 'add' ? '' : x.target.value,
            slot: Number(x.slot.value)
          })),
          clientKeys: $('transfer-selection-keys').checked,
          dropIncompatibleKeys: $('transfer-selection-drop').checked,
          acceptDisruption: $('transfer-selection-disruption').checked
        };
        const result = await api('/transfer/preview', 'POST', {
          ...inspected,
          secret: $('transfer-import-secret').value,
          selection
        });
        if (sequence !== transferSequence || !getSession().csrf) return;
        transferInspection = {
          archive: inspected.archive,
          ticket: result.ticket
        };
        showTransferPlan(result, inspected.archive, selection);
      });
    });
    $('transfer-confirm-form').addEventListener('submit', event => {
      event.preventDefault();
      busy(event.submitter, async () => {
        if (!transferPending || !$('transfer-confirm').checked) throw new Error('Preview the archive and confirm replacement first.');
        const pending = transferPending,
          secret = $('transfer-import-secret').value;
        clearTransferSecrets();
        try {
          const result = await api('/transfer/import', 'POST', {
            ...pending,
            secret,
            confirm: true
          });
          signedOut();
          notify(`Import complete. Sign in as ${result.login} with the credentials shown in the import plan${result.panelOrigin ? ' at ' + result.panelOrigin : ''}. Update DNS and stop the old VPN server when ready.`);
        } catch (error) {
          if (error.status) throw error;
          signedOut();
          throw new Error('Connection interrupted during import. Check the destination and try signing in with the source credentials before attempting another import.');
        }
      });
    });
  }
  return {
    init,
    clear: clearTransferSecrets
  };
}
