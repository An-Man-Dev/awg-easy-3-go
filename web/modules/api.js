// The transport owns request/confirmation handling; UI state is supplied by the caller.
export function createAPI({
  getSession,
  requestActionProof,
  onUnauthorized,
  onNetworkChangeStart,
  onNetworkChangeEnd,
  fetchRequest = globalThis.fetch
}) {
  async function api(path, method = 'GET', body, signal, proof) {
    const generation = getSession().generation;
    const assertCurrentSession = () => {
      if (generation !== getSession().generation) throw new Error('Session changed; request discarded.');
    };
    const headers = {
      ...proof
    };
    let payload;
    if (body?.archive instanceof Blob) {
      const {
        archive,
        ...metadata
      } = body;
      const json = new TextEncoder().encode(JSON.stringify(metadata));
      const length = new DataView(new ArrayBuffer(4));
      length.setUint32(0, json.byteLength);
      headers['Content-Type'] = 'application/vnd.awg-panel.transfer';
      payload = new Blob([length, json, archive]);
      json.fill(0);
    } else if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    if (method !== 'GET' || proof) headers['X-CSRF-Token'] = getSession().csrf;
    const networkChange = getSession().account?.role === 'superadmin' && method !== 'GET' && (path.startsWith('/peers') || path.startsWith('/accounts') || ['/addresses', '/transfer/import', '/network-reapply'].includes(path));
    if (networkChange) {
      onNetworkChangeStart();
    }
    let response, data;
    try {
      response = await fetchRequest(`/api${path}`, {
        method,
        headers,
        body: payload,
        credentials: 'same-origin',
        cache: 'no-store',
        signal
      });
      data = await response.json();
    } finally {
      if (networkChange) {
        onNetworkChangeEnd();
      }
    }
    assertCurrentSession();
    if (response.status === 428 && data.confirmation && !proof) {
      const confirmation = await requestActionProof(path, method, body, data.confirmation);
      try {
        assertCurrentSession();
        return await api(path, method, body, signal, confirmation);
      } finally {
        for (const key of Object.keys(confirmation)) confirmation[key] = '';
      }
    }
    if (!response.ok) {
      if (response.status === 401 && !path.startsWith('/login')) onUnauthorized();
      const error = new Error(data.error || 'Request failed');
      error.status = response.status;
      throw error;
    }
    return data;
  }

  return api;
}
