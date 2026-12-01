// A card keeps its original snapshot pin. Its I2P Destination can authorize a
// fresh digest for the same URL as public RouterInfos expire.
import { base64urlDecode, base64urlEncode } from './encoding.js';

export async function renewedSnapshotDigest(card, fetcher = globalThis.fetch) {
  const pin = card.snapshotSha256.toLowerCase();
  const dest = card.destBytes;
  if (!dest || dest.length < 391 || dest[384] !== 5 || dest[387] !== 0 || dest[388] !== 7) return pin;
  return await signedSnapshotDigest(card.snapshotUrl, dest.slice(352, 384), fetcher) ?? pin;
}

// Reject unknown fields before publishing the deployment's bootstrap configuration.
export function validatePublicBootstrap(value) {
  const raw = !Object.hasOwn(value ?? {}, 'forwarder_url');
  const signed = Object.hasOwn(value ?? {}, 'snapshot_signing_key');
  const anchor = signed ? 'snapshot_signing_key' : 'snapshot_sha256';
  const fields = raw ? ['snapshot_url', anchor] : ['forwarder_url', 'snapshot_url', 'capability', anchor];
  if (raw && value?.transport === 'raw') fields.push('transport');
  if (!value || Object.keys(value).length !== fields.length ||
      fields.some(name => typeof value[name] !== 'string' || !Object.hasOwn(value, name))) {
    throw new Error('Invalid public bootstrap fields');
  }
  for (const [name, protocol] of [['forwarder_url', 'wss:'], ['snapshot_url', 'https:']]) {
    if (raw && name === 'forwarder_url') continue;
    let url;
    try { url = new URL(value[name]); } catch { throw new Error('Invalid public bootstrap URL'); }
    const host = url.hostname.replace(/\.$/, '');
    if (url.protocol !== protocol || url.username || url.password || url.search || url.hash ||
        !host.includes('.') || /(?:^|\.)(?:localhost|local|internal|invalid|i2p)$/.test(host) ||
        /^(?:0|10|127|169\.254|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9.]+$/.test(host)) {
      throw new Error('Public bootstrap requires secure public URLs');
    }
  }
  if (!signed && !/^[0-9a-f]{64}$/i.test(value.snapshot_sha256)) throw new Error('Invalid public snapshot digest');
  for (const field of fields.filter(name => name === 'capability' || name === 'snapshot_signing_key')) {
    const token = value[field];
    if (!/^[A-Za-z0-9_-]{43}$/.test(token) || base64urlEncode(base64urlDecode(token)) !== token) {
      throw new Error('Invalid public bootstrap key or capability');
    }
  }
  if (raw) return { snapshot_url: value.snapshot_url, [anchor]: value[anchor], transport: 'raw' };
  return Object.fromEntries(fields.map(name => [name, value[name]]));
}

export const missingPublicBootstrap = 'This deployment needs a public I2P bootstrap configuration.';
export const mixedBootstrap = 'This card shares its private bootstrap settings with the public deployment.';
export const fullTrialRequired = 'Use the full I2CARD2 code from your trial card.';

export function cardBootstrapError(card, config) {
  if (!config) return card.bootstrapMode === 'public' ? missingPublicBootstrap : null;
  if (card.bootstrapMode === 'public') return null;
  const publicHosts = [config.forwarder_url, config.snapshot_url].filter(Boolean).map(value => new URL(value).hostname.replace(/\.$/, ''));
  for (const value of [card.forwarderUrl, card.snapshotUrl]) {
    if (!value) continue;
    let url;
    try { url = new URL(value); } catch { return 'Invalid card bootstrap URL'; }
    if (publicHosts.includes(url.hostname.replace(/\.$/, ''))) return mixedBootstrap;
    if (url.hostname === 'invalid' || url.hostname.endsWith('.invalid')) return 'Offline preview card';
  }
  return config.capability && config.capability === card.forwarderCapability ? mixedBootstrap : null;
}

export async function publicRouterConfig(publicBootstrap, fetcher) {
  const config = validatePublicBootstrap(publicBootstrap);
  const digest = config.snapshot_sha256?.toLowerCase() ?? await signedSnapshotDigest(config.snapshot_url, base64urlDecode(config.snapshot_signing_key), fetcher);
  if (!digest) throw new Error('Public I2P snapshot verification failed');
  if (config.transport === 'raw') return { transport: 'raw', snapshot_url: config.snapshot_url, snapshot_sha256: digest };
  return { forwarder_url: config.forwarder_url, snapshot_url: config.snapshot_url, capability: config.capability,
    snapshot_sha256: digest, transport: 'wss' };
}

async function signedSnapshotDigest(snapshotUrl, signingKey, fetcher = globalThis.fetch) {
  try {
    const sidecar = new URL(snapshotUrl);
    sidecar.pathname += '.json';
    const response = await fetcher(sidecar, {
      signal: AbortSignal.timeout(8000), redirect: 'error', credentials: 'omit',
      referrerPolicy: 'no-referrer', cache: 'no-store',
    });
    if (!response.ok || Number(response.headers.get('Content-Length')) > 1024) return null;
    const reader = response.body.getReader();
    const bytes = new Uint8Array(1024);
    let used = 0;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        if (used + value.length > bytes.length) { await reader.cancel(); return null; }
        bytes.set(value, used);
        used += value.length;
      }
    } finally { reader.releaseLock(); }
    const { issued, sha256, signature } = JSON.parse(new TextDecoder().decode(bytes.subarray(0, used)));
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(issued) || issued < now - 86400 || issued > now + 300
        || typeof sha256 !== 'string' || typeof signature !== 'string'
        || !/^[a-f0-9]{64}$/.test(sha256) || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return null;
    const key = await crypto.subtle.importKey('raw', signingKey, 'Ed25519', false, ['verify']);
    const data = new TextEncoder().encode(`I2PHONE-NETDB-V1\n${issued}\n${sha256}\n`);
    const valid = await crypto.subtle.verify('Ed25519', key, base64urlDecode(signature), data);
    return valid ? sha256 : null;
  } catch {
    return null;
  }
}
