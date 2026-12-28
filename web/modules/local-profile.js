let localProfilePromise;
export async function localProfileReady() {
  if (!globalThis.crypto?.getRandomValues) throw new Error('Secure randomness is unavailable in this browser.');
  if (!localProfilePromise) localProfilePromise = (async () => {
    const go = new Go();
    const response = await fetch('/profile.wasm', {
      cache: 'no-store'
    });
    if (!response.ok) throw new Error('Browser profile builder is unavailable.');
    const module = await WebAssembly.instantiate(await response.arrayBuffer(), go.importObject);
    void go.run(module.instance);
    if (typeof awgLocalKeys !== 'function') throw new Error('Browser profile builder failed to start.');
  })().catch(e => {
    localProfilePromise = null;
    throw e;
  });
  return localProfilePromise;
}
