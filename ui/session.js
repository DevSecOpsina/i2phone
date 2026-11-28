// Per-card session helpers shared by the application shell and the Node tests:
// the stable profile name of a card, recent calls that belong to one card
// only, and removal of storage keys written by earlier releases.

import { bytesToHex, utf8Encode } from './encoding.js';
import { sha256 } from './hash.js';

export const RECENT_CALLS_PREFIX = 'i2phone.recent-calls.v2:';
export const RECENT_LIMIT = 8;
// Earlier releases kept the encrypted profile next to its key, and one global
// list of dialed numbers, in localStorage. They are migrated once and removed.
export const LEGACY_STORAGE_KEYS = Object.freeze({
  deviceKey: 'i2phone.device-key.v1',
  profile: 'i2phone.profile.v1',
  recentCalls: 'i2phone.recent-calls.v1',
});

// Stable, file-name-safe identity of a card. Two cards that share a card id
// and extension but differ in key or gateway get different names.
export function profileNameFor(card) {
  const label = `${card.cardId || 'card'}-${card.operatorExtension || '0'}`.replace(/[^a-zA-Z0-9_-]/g, '-').slice(0, 40);
  const digest = bytesToHex(sha256(utf8Encode(`${card.clientPubkeyHex ?? ''}|${card.serverB32 ?? ''}`))).slice(0, 12);
  return `${label}-${digest}`;
}

export function recentCallsKey(profileName) {
  return `${RECENT_CALLS_PREFIX}${profileName}`;
}

function read(storage, key) {
  try {
    return storage?.getItem(key) ?? null;
  } catch {
    return null;
  }
}

// Numbers dialed with one card. Without a card there is no list at all.
export function loadRecentCalls(storage, profileName) {
  if (!profileName) return [];
  try {
    const list = JSON.parse(read(storage, recentCallsKey(profileName)) ?? '[]');
    return Array.isArray(list)
      ? list.filter((item) => typeof item === 'string' && item.trim()).slice(0, RECENT_LIMIT) : [];
  } catch {
    return [];
  }
}

export function rememberRecentCall(storage, profileName, number) {
  const clean = String(number ?? '').trim();
  if (!profileName || !clean) return loadRecentCalls(storage, profileName);
  const numbers = [clean, ...loadRecentCalls(storage, profileName).filter((item) => item !== clean)].slice(0, RECENT_LIMIT);
  try {
    storage?.setItem(recentCallsKey(profileName), JSON.stringify(numbers));
  } catch {
    // Private browsing can deny storage; the list then lives for this call only.
  }
  return numbers;
}

export function forgetRecentCalls(storage, profileName) {
  if (!profileName) return;
  try {
    storage?.removeItem(recentCallsKey(profileName));
  } catch {
    // Nothing to remove when storage is unavailable.
  }
}

// Returns the legacy {envelope, key} pair once, if present and well-formed,
// and removes every legacy key either way.
export function takeLegacySession(storage) {
  let session = null;
  try {
    const stored = JSON.parse(read(storage, LEGACY_STORAGE_KEYS.profile) ?? 'null');
    if (stored?.envelope && typeof stored.key === 'string') session = stored;
  } catch {
    session = null;
  }
  for (const key of Object.values(LEGACY_STORAGE_KEYS)) {
    try {
      storage?.removeItem(key);
    } catch {
      // Nothing to remove when storage is unavailable.
    }
  }
  return session;
}

// One promise chain for every storage mutation. Tasks run strictly one after
// another in the order they were queued, so a slow save can never interleave
// with a later delete or with the save of another card. A failing task does
// not stop the queue.
export function createStorageQueue() {
  let tail = Promise.resolve();
  return {
    run(task) {
      const result = tail.then(() => task());
      tail = result.then(() => undefined, () => undefined);
      return result;
    },
    // Resolves when everything queued so far has finished.
    idle() {
      return tail;
    },
  };
}

// The three storage operations of a card session. Each runs on the tab's queue
// (FIFO within the tab) and, inside the store, under the origin-wide lock with
// the epoch checks that keep several tabs from undoing each other.

// A newly opened card. Resolves to { saved, cardEpoch }; cardEpoch is null
// when the device storage is unavailable and the card lives in this tab only.
export function queueCardOpen(queue, store, profileName, profile, isOwner, options = {}) {
  return queue.run(async () => {
    if (!isOwner()) return { saved: false, cardEpoch: null };
    try {
      return await store.saveOpenedCard(profileName, profile, isOwner, undefined, options);
    } catch {
      return { saved: false, cardEpoch: null };
    }
  });
}

// A change to the open card, such as its caller ID. cardEpoch is the epoch
// this tab received when it opened or restored the card.
export function queueCardUpdate(queue, store, profileName, profile, cardEpoch, isOwner) {
  return queue.run(async () => {
    if (!isOwner() || cardEpoch === null || cardEpoch === undefined) return false;
    try {
      return await store.saveCardUpdate(profileName, profile, cardEpoch, isOwner);
    } catch {
      return false;
    }
  });
}

// "Change card". The saved profile is removed only if this tab still holds it.
export function queueCardRemoval(queue, store, storage, profileName, cardEpoch) {
  return queue.run(async () => {
    if (!profileName) return false;
    forgetRecentCalls(storage, profileName);
    if (cardEpoch === null || cardEpoch === undefined) return false;
    try {
      return await store.forgetActiveCard(profileName, cardEpoch);
    } catch {
      return false;
    }
  });
}
