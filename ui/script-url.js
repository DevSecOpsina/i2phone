// IWA enforces Trusted Types for script-loading APIs. This policy only permits
// the fixed, same-package entry points used by the handset.
const urls = Object.freeze({
  worker: new URL('./worker.js', import.meta.url).href,
  torWorker: new URL('./tor-worker.js', import.meta.url).href,
  worklet: new URL('./audio-worklet.js', import.meta.url).href,
  serviceWorker: new URL('./sw.js', import.meta.url).href,
});
const allowed = new Set(Object.values(urls));
const policy = globalThis.trustedTypes?.createPolicy('i2phone-script-urls', {
  createScriptURL(value) {
    if (!allowed.has(value)) throw new TypeError('Unapproved script URL');
    return value;
  },
});

export function scriptURL(name) {
  if (!Object.hasOwn(urls, name)) throw new TypeError('Unapproved script name');
  return policy ? policy.createScriptURL(urls[name]) : urls[name];
}
