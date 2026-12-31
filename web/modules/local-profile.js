import {
  t
} from './i18n.js';
let localProfilePromise;
export async function localProfileReady() {
  if (!globalThis.crypto?.getRandomValues) throw new Error(t('noRandom'));
  if (!localProfilePromise) localProfilePromise = (async () => {
    const go = new Go();
    const response = await fetch('/profile.wasm', {
      cache: 'no-store'
    });
    if (!response.ok) throw new Error(t('noBuilder'));
    const module = await WebAssembly.instantiate(await response.arrayBuffer(), go.importObject);
    void go.run(module.instance);
    if (typeof awgLocalKeys !== 'function') throw new Error(t('builderFailed'));
  })().catch(e => {
    localProfilePromise = null;
    throw e;
  });
  return localProfilePromise;
}
