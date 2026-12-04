// A card keeps its original snapshot pin. Its I2P Destination can authorize a
// fresh digest for the same URL as public RouterInfos expire.
import { base64urlDecode, base64urlEncode } from './encoding.js';

export async function renewedSnapshotDigest(card, fetcher = globalThis.fetch) {
  const pin = card.snapshotSha256.toLowerCase();
  const dest = card.destBytes;
  if (!dest || dest.length < 391 || dest[384] !== 5 || dest[387] !== 0 || dest[388] !== 7) return pin;
  return await signedSnapshotDigest(card.snapshotUrl, dest.slice(352, 384), fetcher).catch(() => null) ?? pin;
}

function publicURL(value, protocol, isPeer = false) {
  let url;
  try { url = new URL(value); } catch { throw new Error('Invalid public bootstrap URL'); }
  const host = url.hostname.replace(/\.$/, '');
  const pinnedPeer = isPeer && /^\?key=[a-f\d]{64}$/i.test(url.search);
  const allowedScheme = url.protocol === protocol || (isPeer && url.protocol === 'ws:');
  if (typeof value !== 'string' || !allowedScheme || url.username || url.password || (url.search && !pinnedPeer) || url.hash ||
      !host.includes('.') || /(?:^|\.)(?:localhost|local|internal|invalid|i2p)$/.test(host) ||
      /^(?:0|10|127|169\.254|172\.(?:1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9.]+$/.test(host)) {
    throw new Error('Public bootstrap requires secure public URLs');
  }
  return url.href;
}

// Reject unknown fields before publishing the deployment's bootstrap configuration.
export function validatePublicBootstrap(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid public bootstrap fields');
  const ygg = value.transport === 'ygg';
  const direct = !Object.hasOwn(value, 'forwarder_url');
  const signed = Object.hasOwn(value, 'snapshot_signing_key');
  const anchor = signed ? 'snapshot_signing_key' : 'snapshot_sha256';
  const fields = direct ? ['snapshot_url', anchor] : ['forwarder_url', 'snapshot_url', 'capability', anchor];
  if (direct && (value.transport === 'raw' || ygg)) fields.push('transport');
  if (direct && ygg) fields.push('ygg_peers');
  if (Object.keys(value).length !== fields.length || fields.some(name =>
    !Object.hasOwn(value, name) || (name !== 'ygg_peers' && typeof value[name] !== 'string'))) {
    throw new Error('Invalid public bootstrap fields');
  }
  publicURL(value.snapshot_url, 'https:');
  if (!direct) publicURL(value.forwarder_url, 'wss:');
  if (!signed && !/^[0-9a-f]{64}$/i.test(value.snapshot_sha256)) throw new Error('Invalid public snapshot digest');
  for (const field of fields.filter(name => name === 'capability' || name === 'snapshot_signing_key')) {
    const token = value[field];
    if (!/^[A-Za-z0-9_-]{43}$/.test(token) || base64urlEncode(base64urlDecode(token)) !== token) {
      throw new Error('Invalid public bootstrap key or capability');
    }
  }
  if (ygg) {
    if (!Array.isArray(value.ygg_peers) || !value.ygg_peers.length) throw new Error('Yggdrasil requires at least one WebSocket peer');
    const peers = [...new Set(value.ygg_peers.map(peer => publicURL(peer, 'wss:', true)))];
    return { snapshot_url: value.snapshot_url, [anchor]: value[anchor], transport: 'ygg', ygg_peers: peers };
  }
  if (direct) return { snapshot_url: value.snapshot_url, [anchor]: value[anchor], transport: 'raw' };
  return Object.fromEntries(fields.map(name => [name, value[name]]));
}

// The same public distribution runs in a tab, a PWA and an installed IWA.
export function selectDirectBootstrap(mesh, context = globalThis) {
  if (context.location?.protocol === 'isolated-app:' && typeof context.TCPSocket === 'function') {
    const { ygg_peers, ...config } = mesh;
    return { ...config, transport: 'raw' };
  }
  return mesh;
}

// An HTTPS document cannot open a cleartext socket to a public peer.
// The local HTTP edition keeps Web Crypto and can dial both transports.
export function eligibleYggPeers(peers, protocol = globalThis.location?.protocol) {
  return protocol === 'http:' ? peers : peers.filter(peer => /^wss:/i.test(peer));
}

export const YGG_WSS_REQUIRED = 'This page requires a public WSS peer. Only WS peers are configured.';
export const missingPublicBootstrap = 'This deployment needs a public I2P bootstrap configuration.';
export const mixedBootstrap = 'This card shares its private bootstrap settings with the public deployment.';
export const fullTrialRequired = 'Use the full I2CARD2 code from your trial card.';
export const WASM_UNAVAILABLE = 'Calls require WebAssembly. Allow WebAssembly for this site in browser settings, then reload.';
export const YGG_PEER_UNAVAILABLE = 'No Yggdrasil peer accepted the connection.';
export const YGG_START_FAILED = 'The Yggdrasil network stack could not start.';
export const TOR_BOOT_UNAVAILABLE = 'Tor could not start through a public bridge.';
export const HYBRID_PATHS_UNAVAILABLE = 'Both Yggdrasil and Tor are unavailable.';
export const TOR_PATH_TIMEOUT = 'Tor connected, but I2P paths did not become ready in time.';

const snapshotInvalid = 'Public I2P snapshot verification failed';
const snapshotExpired = 'Public I2P snapshot verification failed: snapshot expired.';
const snapshotUnavailable = 'Public I2P snapshot could not be downloaded.';
const startupReasons = new Set([snapshotInvalid, snapshotExpired, snapshotUnavailable,
  WASM_UNAVAILABLE, YGG_PEER_UNAVAILABLE, YGG_START_FAILED, YGG_WSS_REQUIRED,
  TOR_BOOT_UNAVAILABLE, TOR_PATH_TIMEOUT, HYBRID_PATHS_UNAVAILABLE, 'I2P bootstrap unavailable', 'I2P router startup timed out']);
export const isStartupReason = reason => startupReasons.has(reason);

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

// The public netdb branch can stay stale at a raw.githubusercontent.com edge
// after publication. Resolve the same branch and pin both files to one commit.
const netdbArchive = 'https://raw.githubusercontent.com/DevSecOpsina/i2phone/netdb/snapshot.tar.gz';
async function publicSignedSnapshot(config, fetcher, onInventory) {
  const key = base64urlDecode(config.snapshot_signing_key);
  let url = config.snapshot_url;
  let digest;
  try {
    digest = await signedSnapshotDigest(url, key, fetcher, onInventory);
  } catch (error) {
    if (url !== netdbArchive || error.message !== snapshotExpired) throw error;
    try {
      const response = await fetcher('https://api.github.com/repos/DevSecOpsina/i2phone/git/ref/heads/netdb', {
        signal: AbortSignal.timeout(8000), credentials: 'omit', redirect: 'error', referrerPolicy: 'no-referrer',
      });
      if (!response.ok) throw error;
      const { object } = await response.json();
      if (object?.type !== 'commit' || !/^[a-f0-9]{40}$/.test(object.sha)) throw error;
      url = netdbArchive.replace('/netdb/', `/${object.sha}/`);
    } catch { throw error; }
    digest = await signedSnapshotDigest(url, key, fetcher, onInventory);
  }
  if (!digest) throw new Error(snapshotInvalid);
  return { snapshot_url: url, snapshot_sha256: digest };
}

export async function publicRouterConfig(publicBootstrap, fetcher = globalThis.fetch, onInventory) {
  const config = validatePublicBootstrap(publicBootstrap);
  const snapshot = config.snapshot_sha256
    ? { snapshot_url: config.snapshot_url, snapshot_sha256: config.snapshot_sha256.toLowerCase() }
    : await publicSignedSnapshot(config, fetcher, onInventory);
  if (config.transport === 'raw' || config.transport === 'ygg') {
    return { transport: config.transport, ...snapshot };
  }
  return { forwarder_url: config.forwarder_url, capability: config.capability,
    ...snapshot, transport: 'wss' };
}

async function signedSnapshotDigest(snapshotUrl, signingKey, fetcher = globalThis.fetch, onInventory) {
  try {
    const sidecar = new URL(snapshotUrl);
    sidecar.pathname += '.json';
    const response = await fetcher(sidecar, {
      signal: AbortSignal.timeout(8000), redirect: 'error', credentials: 'omit',
      referrerPolicy: 'no-referrer', cache: 'no-store',
    }).catch(() => { throw new Error(snapshotUnavailable); });
    if (!response.ok) throw new Error(snapshotUnavailable);
    if (Number(response.headers.get('Content-Length')) > 1024) return null;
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
    const { issued, sha256, signature, inventory } = JSON.parse(new TextDecoder().decode(bytes.subarray(0, used)));
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(issued) || issued > now + 300
        || typeof sha256 !== 'string' || typeof signature !== 'string'
        || !/^[a-f0-9]{64}$/.test(sha256) || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return null;
    const key = await crypto.subtle.importKey('raw', signingKey, 'Ed25519', false, ['verify']);
    const data = new TextEncoder().encode(`I2PHONE-NETDB-V1\n${issued}\n${sha256}\n`);
    const valid = await crypto.subtle.verify('Ed25519', key, base64urlDecode(signature), data);
    if (valid && issued < now - 86400) throw new Error(snapshotExpired);
    if (!valid) return null;
    if (onInventory && inventory) {
      const { routers, wss, signature } = inventory;
      if (Number.isSafeInteger(routers) && routers >= 0 && Number.isSafeInteger(wss) && wss >= 0 && wss <= routers &&
          typeof signature === 'string' && /^[A-Za-z0-9_-]{86}$/.test(signature)) {
        const bytes = new TextEncoder().encode(`I2PHONE-NETDB-INVENTORY-V1\n${issued}\n${sha256}\n${routers}\n${wss}\n`);
        const verified = await crypto.subtle.verify('Ed25519', key, base64urlDecode(signature), bytes).catch(() => false);
        // Diagnostic delivery is independent of whether the snapshot can bootstrap.
        if (verified) void Promise.resolve().then(() => onInventory({ routers, wss })).catch(() => {});
      }
    }
    return sha256;
  } catch (error) {
    if (isStartupReason(error?.message)) throw error;
    return null;
  }
}
