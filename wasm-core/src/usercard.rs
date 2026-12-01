//! Import both plaintext v1 and encrypted v2 cards into the same validated card.
//! Codes contain the private signing seed and SIP credentials and must be handled as secrets.
use std::collections::BTreeMap;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::prelude::*;
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;
use zeroize::{ZeroizeOnDrop, Zeroizing};

const PREFIX: &str = "I2CARD1-";
const PREFIX_V2: &str = "I2CARD2-";
const V2_MAGIC: &[u8; 8] = b"I2PHNC2\0";
const MODE_SEALED: u8 = 0x00;
const MODE_PIN: u8 = 0x01;
const SEALED_CONTEXT: &[u8] = b"i2phone/card-v2/sealed:";
const MAX_CARD_BYTES: usize = 512 * 1024;

// Text cards use decimal strings. JSON card generators also emit integers.
fn decimal<'de, D: Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Decimal {
        Integer(u16),
        Text(String),
    }
    match Decimal::deserialize(d)? {
        Decimal::Integer(n) => Ok(n),
        Decimal::Text(s) if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) => {
            s.parse().map_err(serde::de::Error::custom)
        }
        _ => Err(serde::de::Error::custom("expected decimal integer")),
    }
}

fn address_claim<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

#[derive(Clone, PartialEq, Serialize, Deserialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub(crate) struct UserCard {
    pub format: String,
    pub card_id: String,
    pub operator_extension: String,
    pub default_verified_caller_id: String,
    pub server_dest_pubkey_b64: String,
    #[serde(default, deserialize_with = "address_claim")]
    pub server_b32: Option<String>,
    pub client_ed25519_seed_hex: String,
    pub client_ed25519_pubkey_hex: String,
    pub sip_password: String,
    #[serde(deserialize_with = "decimal")]
    pub i2p_lanes: u16,
    #[serde(deserialize_with = "decimal")]
    pub i2p_inbound_quantity: u16,
    #[serde(deserialize_with = "decimal")]
    pub i2p_outbound_quantity: u16,
    #[serde(deserialize_with = "decimal")]
    pub i2p_tunnel_length: u16,
    #[serde(deserialize_with = "decimal")]
    pub i2p_window_size: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bootstrap_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub forwarder_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub forwarder_capability: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub snapshot_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub snapshot_sha256: String,
}

fn destination_bytes(b64: &str) -> Result<Vec<u8>, String> {
    if b64.is_empty() || b64.len() > 90_000 {
        return Err("invalid Destination size".into());
    }
    // I2P's Base64 alphabet substitutes '-' and '~' for '+' and '/'.
    let standard = b64.replace('-', "+").replace(['~', '_'], "/");
    BASE64_STANDARD
        .decode(&standard)
        .or_else(|_| BASE64_STANDARD_NO_PAD.decode(&standard))
        .map_err(|_| "invalid Base64 Destination".into())
}

fn destination_address(bytes: &[u8]) -> String {
    let encoded = data_encoding::BASE32_NOPAD.encode(&Sha256::digest(bytes));
    format!("{}.b32.i2p", encoded.to_ascii_lowercase())
}

pub(crate) fn compute_b32(b64: &str) -> Result<String, String> {
    Ok(destination_address(&destination_bytes(b64)?))
}

pub(crate) fn phone_number(input: &str, caller_id: bool) -> Result<&str, String> {
    let number = input.trim_matches(' ');
    let digits = number.strip_prefix('+').unwrap_or(number);
    let lengths = if caller_id { 6..=15 } else { 2..=20 };
    if !lengths.contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(if caller_id {
            "Your verified phone number must contain 6 to 15 digits with an optional leading plus"
        } else {
            "invalid target phone number"
        }
        .into());
    }
    Ok(number)
}

fn endpoint(text: &str, scheme: &str) -> Result<(), String> {
    let url = Url::parse(text).map_err(|_| "invalid network endpoint")?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain("localhost")) => true,
        _ => false,
    };
    if url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || !(url.scheme() == scheme || (loopback && Some(url.scheme()) == scheme.strip_suffix('s')))
    {
        return Err("invalid network endpoint scheme, host, credentials or fragment".into());
    }
    Ok(())
}

impl UserCard {
    pub(crate) fn signing_key(&self) -> Result<SigningKey, String> {
        let mut seed = Zeroizing::new([0; 32]);
        hex::decode_to_slice(&self.client_ed25519_seed_hex, &mut *seed)
            .map_err(|_| "invalid 32-byte Ed25519 signing seed")?;
        Ok(SigningKey::from_bytes(&seed))
    }

    fn validated(mut self) -> Result<Self, String> {
        if self.format != "I2PHONE-CARD-V1" {
            return Err("unsupported card format".into());
        }
        if self.card_id.is_empty()
            || self.card_id.len() > 128
            || self.card_id.chars().any(char::is_control)
            || self.operator_extension.is_empty()
            || self.operator_extension.len() > 16
            || !self.operator_extension.bytes().all(|b| b.is_ascii_digit())
        {
            return Err("invalid card ID or operator extension".into());
        }
        if self.i2p_lanes != 16
            || self.i2p_inbound_quantity != 16
            || self.i2p_outbound_quantity != 16
            || self.i2p_window_size != 256
            || self.i2p_tunnel_length != 1
        {
            return Err("unsupported I2PHONE/1 tunnel configuration".into());
        }
        self.default_verified_caller_id =
            phone_number(&self.default_verified_caller_id, true)?.into();
        let raw = destination_bytes(&self.server_dest_pubkey_b64)?;
        if raw.len() < 387
            || raw.len() != 387 + usize::from(u16::from_be_bytes([raw[385], raw[386]]))
        {
            return Err("truncated I2P Destination".into());
        }
        let address = destination_address(&raw);
        if self
            .server_b32
            .as_ref()
            .is_some_and(|claim| *claim != address)
        {
            return Err("server_b32 does not match Destination".into());
        }
        self.server_b32 = Some(address);
        self.server_dest_pubkey_b64 = BASE64_STANDARD.encode(raw);
        let key = self.signing_key()?;
        self.client_ed25519_seed_hex.make_ascii_lowercase();
        self.client_ed25519_pubkey_hex.make_ascii_lowercase();
        if self.client_ed25519_pubkey_hex != hex::encode(key.verifying_key().as_bytes()) {
            return Err("Ed25519 public key does not match signing seed".into());
        }
        if self.sip_password.is_empty()
            || self.sip_password.len() > 1024
            || self.sip_password.chars().any(char::is_control)
        {
            return Err("invalid SIP password".into());
        }
        if !self.bootstrap_mode.is_empty() {
            if self.bootstrap_mode != "public"
                || [
                    &self.forwarder_url,
                    &self.forwarder_capability,
                    &self.snapshot_url,
                    &self.snapshot_sha256,
                ]
                .iter()
                .any(|field| !field.is_empty())
            {
                return Err("invalid public bootstrap card".into());
            }
            return Ok(self);
        }
        endpoint(&self.snapshot_url, "https")?;
        // A card without a forwarder is a Direct Sockets (raw) card: the
        // browser opens NTCP2 TCP itself, so there is no bridge to validate.
        if !self.forwarder_url.is_empty() {
            endpoint(&self.forwarder_url, "wss")?;
            if BASE64_URL_SAFE_NO_PAD
                .decode(&self.forwarder_capability)
                .map_or(true, |token| token.len() != 32)
            {
                return Err("invalid forwarder capability".into());
            }
        }
        self.snapshot_sha256.make_ascii_lowercase();
        if self.snapshot_sha256.len() != 64
            || !self.snapshot_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid snapshot SHA-256".into());
        }
        Ok(self)
    }

    fn v2_key(mode: u8, salt: &[u8], pin: Option<&str>) -> Result<Zeroizing<[u8; 32]>, String> {
        match mode {
            MODE_SEALED => {
                let mut hasher = Sha256::new();
                hasher.update(SEALED_CONTEXT);
                hasher.update(salt);
                let mut key = Zeroizing::new([0u8; 32]);
                key.copy_from_slice(&hasher.finalize());
                Ok(key)
            }
            MODE_PIN => {
                let pin = pin
                    .filter(|p| !p.is_empty())
                    .ok_or("card PIN or passphrase is required to unlock this encrypted card")?;
                let params = Params::new(8192, 2, 1, Some(32))
                    .map_err(|_| "invalid card Argon2 parameters")?;
                let mut workspace = Zeroizing::new(Vec::<Block>::new());
                workspace
                    .try_reserve_exact(params.block_count())
                    .map_err(|_| "card KDF memory unavailable")?;
                workspace.resize_with(params.block_count(), Block::default);
                let mut key = Zeroizing::new([0u8; 32]);
                Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                    .hash_password_into_with_memory(
                        pin.as_bytes(),
                        salt,
                        key.as_mut_slice(),
                        &mut *workspace,
                    )
                    .map_err(|_| "card key derivation failed")?;
                Ok(key)
            }
            _ => Err("unsupported encrypted card mode".into()),
        }
    }

    fn from_v2_code(code: &str, pin: Option<&str>) -> Result<Self, String> {
        let encoded = code
            .strip_prefix(PREFIX_V2)
            .ok_or("invalid encrypted card code prefix")?;
        let blob = Zeroizing::new(
            BASE64_URL_SAFE_NO_PAD
                .decode(encoded)
                .map_err(|_| "invalid base64url encrypted card code")?,
        );
        if blob.len() < 49 + 16 || &blob[..8] != V2_MAGIC {
            return Err("malformed encrypted card payload".into());
        }
        let mode = blob[8];
        let salt = &blob[9..25];
        let nonce: &[u8; 24] = blob[25..49]
            .try_into()
            .map_err(|_| "invalid encrypted card nonce")?;
        let header = &blob[..49];
        let key = Self::v2_key(mode, salt, pin)?;
        let cipher = XChaCha20Poly1305::new((&*key).into());
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    nonce.into(),
                    Payload {
                        msg: &blob[49..],
                        aad: header,
                    },
                )
                .map_err(|_| "failed to decrypt card (wrong PIN or tampered payload)")?,
        );
        let value: Value =
            serde_json::from_slice(&plaintext).map_err(|_| "invalid decrypted card JSON")?;
        serde_json::from_value::<Self>(value)
            .map_err(|_| "invalid decrypted card fields")?
            .validated()
    }

    pub(crate) fn requires_pin(input: &str) -> bool {
        let trimmed = input.trim();
        let code = if trimmed.starts_with(PREFIX_V2) {
            Some(trimmed)
        } else {
            trimmed
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with(['#', ';']))
                .filter_map(|l| l.split_once('='))
                .find(|(k, _)| k.trim() == "card_code")
                .map(|(_, v)| v.trim())
        };
        let Some(encoded) = code.and_then(|c| c.strip_prefix(PREFIX_V2)) else {
            return false;
        };
        let Ok(blob) = BASE64_URL_SAFE_NO_PAD.decode(encoded) else {
            return false;
        };
        blob.len() >= 49 && &blob[..8] == V2_MAGIC && blob[8] == MODE_PIN
    }

    fn from_code(code: &str) -> Result<Self, String> {
        let bytes = Zeroizing::new(
            BASE64_URL_SAFE_NO_PAD
                .decode(
                    code.strip_prefix(PREFIX)
                        .ok_or("invalid card code prefix")?,
                )
                .map_err(|_| "invalid base64url card code")?,
        );
        let value: Value =
            serde_json::from_slice(&bytes).map_err(|_| "invalid card JSON fields")?;
        let canonical =
            Zeroizing::new(serde_json::to_vec(&value).map_err(|_| "invalid card JSON fields")?);
        if canonical.as_slice() != bytes.as_slice() {
            return Err("noncanonical card JSON".into());
        }
        serde_json::from_value::<Self>(value)
            .map_err(|_| "invalid card JSON fields")?
            .validated()
    }

    #[cfg(test)]
    pub(crate) fn parse(input: &str) -> Result<Self, String> {
        Self::parse_with_pin(input, None)
    }

    pub(crate) fn parse_with_pin(input: &str, pin: Option<&str>) -> Result<Self, String> {
        if input.len() > MAX_CARD_BYTES {
            return Err("card size limit exceeded".into());
        }
        let input = input.trim();
        if input.starts_with(PREFIX_V2) {
            return Self::from_v2_code(input, pin);
        }
        if input.starts_with(PREFIX) {
            return Self::from_code(input);
        }
        let mut fields = BTreeMap::new();
        for line in input
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with(['#', ';']))
        {
            let (key, value) = line.split_once('=').ok_or("expected key = value in card")?;
            if fields.insert(key.trim(), value.trim()).is_some() {
                return Err("duplicate card field".into());
            }
        }
        let embedded = fields.get("card_code").copied();
        if fields.get("format").copied() == Some("I2PHONE-CARD-V2")
            || embedded.is_some_and(|c| c.starts_with(PREFIX_V2))
        {
            let code = embedded.ok_or("missing encrypted card_code in I2PHONE-CARD-V2 card")?;
            if fields.get("format").copied() != Some("I2PHONE-CARD-V2")
                || !code.starts_with(PREFIX_V2)
            {
                return Err("invalid I2PHONE-CARD-V2 envelope".into());
            }
            for secret_key in [
                "forwarder_url",
                "snapshot_url",
                "server_b32",
                "server_dest_pubkey_b64",
                "client_ed25519_seed_hex",
                "sip_password",
                "forwarder_capability",
            ] {
                if fields.contains_key(secret_key) {
                    return Err("plaintext endpoint or credential leaked in V2 card text".into());
                }
            }
            let card = Self::from_v2_code(code, pin)?;
            if fields.get("card_id").is_some_and(|v| *v != card.card_id) {
                return Err("V2 card_id disagrees with encrypted payload".into());
            }
            if fields
                .get("operator_extension")
                .is_some_and(|v| *v != card.operator_extension)
            {
                return Err("V2 operator_extension disagrees with encrypted payload".into());
            }
            return Ok(card);
        }
        let embedded = fields.remove("card_code");
        let card = Self::deserialize(serde::de::value::MapDeserializer::<
            _,
            serde::de::value::Error,
        >::new(fields.into_iter()))
        .map_err(|_| "invalid or missing card fields")?
        .validated()?;
        if let Some(code) = embedded
            && Self::from_code(code)? != card
        {
            return Err("embedded card code disagrees with text fields".into());
        }
        Ok(card)
    }

    pub(crate) fn code(&self) -> Result<String, String> {
        // serde_json's default map ordering sorts keys lexicographically.
        let payload = serde_json::to_value(self).map_err(|_| "card serialization failed")?;
        let bytes =
            Zeroizing::new(serde_json::to_vec(&payload).map_err(|_| "card serialization failed")?);
        Ok(format!(
            "{PREFIX}{}",
            BASE64_URL_SAFE_NO_PAD.encode(&*bytes)
        ))
    }

    pub(crate) fn summary(&self) -> Value {
        serde_json::json!({
            "card_id": self.card_id, "operator_extension": self.operator_extension,
            "server_b32": self.server_b32, "format": self.format,
            "default_verified_caller_id": self.default_verified_caller_id,
            "i2p_lanes": self.i2p_lanes, "i2p_inbound_quantity": self.i2p_inbound_quantity,
            "i2p_outbound_quantity": self.i2p_outbound_quantity,
            "i2p_tunnel_length": self.i2p_tunnel_length, "i2p_window_size": self.i2p_window_size
        })
    }
}
