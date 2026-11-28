//! Two independent OPFS slots. The generation at bytes 8..16 is little-endian.
//! Select by checksum and generation before attempting either AEAD operation.
//! Worker writes the inactive slot, flushes it, then acknowledges persistence.
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{random_array, usercard::UserCard};

const MAGIC: &[u8; 8] = b"I2PHNBW1";
const WRAP_CONTEXT: &[u8] = b"i2phone/browser/profile-key/v1";
const MAX_SLOT: usize = 1024 * 1024;
// MAGIC | generation | salt | wrapping nonce | wrapped 32-byte key + tag |
// record nonce | encrypted JSON + tag | SHA-256 over all preceding bytes.
const SALT: std::ops::Range<usize> = 16..32;
const WRAP_NONCE: std::ops::Range<usize> = 32..56;
const WRAPPED_KEY: std::ops::Range<usize> = 56..104;
const RECORD_NONCE: std::ops::Range<usize> = 104..128;
const HEADER_SIZE: usize = RECORD_NONCE.end;

#[derive(Clone, Serialize, Deserialize, ZeroizeOnDrop)]
pub(crate) struct CallRecord {
    pub call_id: String,
    pub direction: String,
    pub number: String,
    pub started_ms: u64,
    pub duration_seconds: u32,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct UserProfile {
    pub card: UserCard,
    pub verified_caller_id: String,
    pub call_history: Vec<CallRecord>,
}

impl UserProfile {
    pub fn new(card: UserCard) -> Self {
        Self {
            verified_caller_id: card.default_verified_caller_id.clone(),
            card,
            call_history: Vec::new(),
        }
    }
}

fn wrapping_key(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    if password.is_empty() || password.len() > 4096 {
        return Err("invalid vault password length".into());
    }
    let (memory, rounds) = if cfg!(test) { (128, 1) } else { (65536, 3) };
    let params =
        Params::new(memory, rounds, 1, Some(32)).map_err(|_| "invalid Argon2 parameters")?;
    let mut workspace = Zeroizing::new(Vec::<Block>::new());
    workspace
        .try_reserve_exact(params.block_count())
        .map_err(|_| "vault KDF memory unavailable")?;
    workspace.resize_with(params.block_count(), Block::default);
    let mut derived = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(
            password.as_bytes(),
            salt,
            derived.as_mut_slice(),
            &mut *workspace,
        )
        .map_err(|_| "vault KDF failed")?;
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(Some(salt), &*derived)
        .expand(WRAP_CONTEXT, &mut *key)
        .map_err(|_| "vault key expansion failed")?;
    Ok(key)
}

struct Selection<'a> {
    bytes: &'a [u8],
    generation: u64,
    recovered_torn_slot: bool,
}

/// Only incomplete writes can be skipped. A complete, unsupported or
/// unauthentic record fails closed, including conflicts at one generation.
fn newest<'a>(slots: [&'a [u8]; 2]) -> Result<Selection<'a>, String> {
    let mut best: Option<(&[u8], u64)> = None;
    let mut recovered = false;
    for bytes in slots.into_iter().filter(|s| !s.is_empty()) {
        if bytes.len() > MAX_SLOT {
            return Err("vault slot exceeds size limit".into());
        }
        if bytes.len() < 32
            || Sha256::digest(&bytes[..bytes.len() - 32])[..] != bytes[bytes.len() - 32..]
        {
            recovered = true;
            continue;
        }
        if bytes.len() < HEADER_SIZE + 16 + 32 || &bytes[..8] != MAGIC {
            return Err("invalid vault header".into());
        }
        let generation = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        if generation == 0 {
            return Err("invalid vault generation".into());
        }
        match best {
            Some((prior, n)) if n == generation && prior != bytes => {
                return Err("conflicting vault generations".into());
            }
            Some((_, n)) if n >= generation => (),
            _ => best = Some((bytes, generation)),
        }
    }
    let (bytes, generation) = best.ok_or("no complete encrypted profile slot")?;
    Ok(Selection {
        bytes,
        generation,
        recovered_torn_slot: recovered,
    })
}

pub(crate) struct Vault {
    key: Zeroizing<[u8; 32]>,
    // salt, wrapping nonce and wrapped record key are public header fields.
    wrapping: Vec<u8>,
    pub generation: u64,
    pub recovered_torn_slot: bool,
    pub slot: Vec<u8>,
    pub profile: UserProfile,
}

impl Vault {
    pub fn create(card: UserCard, password: &str) -> Result<Self, String> {
        let salt = random_array::<16>()?;
        let nonce = random_array::<24>()?;
        let key = Zeroizing::new(random_array::<32>()?);
        let kek = wrapping_key(password, &salt)?;
        let wrapped = XChaCha20Poly1305::new((&*kek).into())
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &*key,
                    aad: MAGIC,
                },
            )
            .map_err(|_| "vault key wrapping failed")?;
        let mut vault = Self {
            key,
            wrapping: [salt.as_slice(), nonce.as_slice(), wrapped.as_slice()].concat(),
            generation: 1,
            recovered_torn_slot: false,
            slot: vec![],
            profile: UserProfile::new(card),
        };
        vault.slot = vault.seal(&vault.profile, 1)?;
        Ok(vault)
    }

    pub fn open(password: &str, slots: [&[u8]; 2]) -> Result<Self, String> {
        let selected = newest(slots)?;
        let b = selected.bytes;
        let kek = wrapping_key(password, &b[SALT])?;
        let raw_key = Zeroizing::new(
            XChaCha20Poly1305::new((&*kek).into())
                .decrypt(
                    b[WRAP_NONCE].try_into().unwrap(),
                    Payload {
                        msg: &b[WRAPPED_KEY],
                        aad: MAGIC,
                    },
                )
                .map_err(|_| "wrong password or damaged vault key")?,
        );
        let key: Zeroizing<[u8; 32]> = Zeroizing::new(
            raw_key
                .as_slice()
                .try_into()
                .map_err(|_| "invalid vault key size")?,
        );
        let plain = Zeroizing::new(
            XChaCha20Poly1305::new((&*key).into())
                .decrypt(
                    b[RECORD_NONCE].try_into().unwrap(),
                    Payload {
                        msg: &b[HEADER_SIZE..b.len() - 32],
                        aad: &b[..HEADER_SIZE],
                    },
                )
                .map_err(|_| "vault record authentication failed")?,
        );
        let profile =
            serde_json::from_slice(&plain).map_err(|_| "invalid encrypted profile JSON")?;
        Ok(Self {
            key,
            wrapping: b[SALT.start..WRAPPED_KEY.end].to_vec(),
            generation: selected.generation,
            recovered_torn_slot: selected.recovered_torn_slot,
            slot: b.to_vec(),
            profile,
        })
    }

    fn seal(&self, profile: &UserProfile, generation: u64) -> Result<Vec<u8>, String> {
        let plain = Zeroizing::new(
            serde_json::to_vec(profile).map_err(|_| "profile serialization failed")?,
        );
        if plain.len() > MAX_SLOT - HEADER_SIZE - 48 {
            return Err("profile exceeds vault limit".into());
        }
        let nonce = random_array::<24>()?;
        let mut slot = Vec::with_capacity(HEADER_SIZE + plain.len() + 48);
        slot.extend_from_slice(MAGIC);
        slot.extend_from_slice(&generation.to_le_bytes());
        slot.extend_from_slice(&self.wrapping);
        slot.extend_from_slice(&nonce);
        let cipher = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: &plain,
                    aad: &slot,
                },
            )
            .map_err(|_| "vault encryption failed")?;
        slot.extend_from_slice(&cipher);
        slot.extend_from_slice(&Sha256::digest(&slot));
        Ok(slot)
    }

    /// Publish a mutation to this session only once encryption succeeds.
    pub fn update(&mut self, edit: impl FnOnce(&mut UserProfile)) -> Result<(), String> {
        let generation = self
            .generation
            .checked_add(1)
            .ok_or("vault generation exhausted")?;
        let mut next = self.profile.clone();
        edit(&mut next);
        let slot = self.seal(&next, generation)?;
        self.profile = next;
        self.slot = slot;
        self.generation = generation;
        Ok(())
    }
}
