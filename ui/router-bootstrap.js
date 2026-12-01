// A card keeps its original snapshot pin. Its I2P Destination can authorize a
// fresh digest for the same URL as public RouterInfos expire.
import { base64urlDecode } from './encoding.js';

export async function renewedSnapshotDigest(card, fetcher = globalThis.fetch) {
  const pin = card.snapshotSha256.toLowerCase();
  const dest = card.destBytes;
  if (!dest || dest.length < 391 || dest[384] !== 5 || dest[387] !== 0 || dest[388] !== 7) return pin;
  try {
    const sidecar = new URL(card.snapshotUrl);
    sidecar.pathname += '.json';
    const response = await fetcher(sidecar, {
      signal: AbortSignal.timeout(8000), redirect: 'error', credentials: 'omit',
      referrerPolicy: 'no-referrer', cache: 'no-store',
    });
    if (!response.ok || Number(response.headers.get('Content-Length')) > 1024) return pin;
    const reader = response.body.getReader();
    const bytes = new Uint8Array(1024);
    let used = 0;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (used + value.length > bytes.length) { await reader.cancel(); return pin; }
        bytes.set(value, used);
        used += value.length;
      }
    } finally { reader.releaseLock(); }
    const { issued, sha256, signature } = JSON.parse(new TextDecoder().decode(bytes.subarray(0, used)));
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(issued) || issued < now - 86400 || issued > now + 300
        || !/^[a-f0-9]{64}$/.test(sha256) || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return pin;
    const key = await crypto.subtle.importKey('raw', dest.slice(352, 384), 'Ed25519', false, ['verify']);
    const data = new TextEncoder().encode(`I2PHONE-NETDB-V1\n${issued}\n${sha256}\n`);
    const valid = await crypto.subtle.verify('Ed25519', key, base64urlDecode(signature), data);
    return valid ? sha256 : pin;
  } catch {
    return pin;
  }
}
