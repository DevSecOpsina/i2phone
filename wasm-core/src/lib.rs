//! I2PHONE/1 wire and storage primitives. The browser worker owns the I2P
//! streams and the OPFS handles. All wire frames here include the u32 length.
mod audio;
mod lanes;
mod usercard;
mod vault;

use wasm_bindgen::prelude::*;

fn random_array<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| "secure randomness unavailable")?;
    Ok(bytes)
}

fn js_err(msg: String) -> JsValue {
    JsValue::from_str(&msg)
}

#[cfg(target_arch = "wasm32")]
mod opfs;
pub use lanes::{MAX_CONCURRENT_STREAMS, SoftphoneEngine};
use usercard::UserCard;
use vault::{CallRecord, Vault};

#[wasm_bindgen]
pub fn card_requires_pin(input: &str) -> bool {
    UserCard::requires_pin(input)
}

#[wasm_bindgen]
pub fn parse_usercard(input: &str, pin: Option<String>) -> Result<String, JsValue> {
    let card = UserCard::parse_with_pin(input, pin.as_deref()).map_err(js_err)?;
    let mut view = card.summary();
    view["card_code"] = card.code().map_err(js_err)?.into();
    Ok(view.to_string())
}

#[wasm_bindgen]
pub fn compute_b32_from_dest_b64(dest_b64: &str) -> Result<String, JsValue> {
    usercard::compute_b32(dest_b64).map_err(js_err)
}

#[wasm_bindgen]
pub struct VaultSession {
    inner: Vault,
    #[cfg(target_arch = "wasm32")]
    disk: opfs::DiskState,
}

#[wasm_bindgen]
impl VaultSession {
    /// Initializes generation one. The worker can persist it with persist_opfs
    /// or export opaque bytes to an application-owned slot store.
    pub fn create_profile(
        card_input: &str,
        password: &str,
        pin: Option<String>,
    ) -> Result<VaultSession, JsValue> {
        let card = UserCard::parse_with_pin(card_input, pin.as_deref()).map_err(js_err)?;
        Ok(Self {
            inner: Vault::create(card, password).map_err(js_err)?,
            #[cfg(target_arch = "wasm32")]
            disk: opfs::DiskState::new([&[], &[]], 0),
        })
    }
    /// Pass an empty Uint8Array for each absent slot.
    pub fn unlock_profile(
        password: &str,
        slot_a: &[u8],
        slot_b: &[u8],
    ) -> Result<VaultSession, JsValue> {
        let inner = Vault::open(password, [slot_a, slot_b]).map_err(js_err)?;
        #[cfg(target_arch = "wasm32")]
        let disk = opfs::DiskState::new([slot_a, slot_b], usize::from(inner.slot == slot_a));
        Ok(Self {
            inner,
            #[cfg(target_arch = "wasm32")]
            disk,
        })
    }
    pub fn update_verified_caller_id(&mut self, number: &str) -> Result<(), JsValue> {
        let number = usercard::phone_number(number, true).map_err(js_err)?;
        if self.inner.profile.verified_caller_id != number {
            self.inner
                .update(|p| p.verified_caller_id = number.into())
                .map_err(js_err)?;
        }
        Ok(())
    }
    /// Idempotent for a given generation, suitable for retrying failed writes.
    pub fn export_encrypted_slot(&self) -> Vec<u8> {
        self.inner.slot.clone()
    }

    /// Public metadata only. Signing keys, SIP and forwarder credentials stay
    /// out of the UI projection.
    pub fn profile_json(&self) -> String {
        let p = &self.inner.profile;
        let mut view = p.card.summary();
        view["verified_caller_id"] = p.verified_caller_id.clone().into();
        view["call_history"] = serde_json::json!(p.call_history);
        view["generation"] = self.inner.generation.into();
        view["recovered_torn_slot"] = self.inner.recovered_torn_slot.into();
        view.to_string()
    }

    /// Contains a bearer capability. Keep this result inside the router worker.
    pub fn network_config_json(&self) -> String {
        let c = &self.inner.profile.card;
        let mut config = serde_json::Map::new();
        config.insert("server_b32".into(), c.server_b32.clone().into());
        config.insert("snapshot_url".into(), c.snapshot_url.clone().into());
        config.insert("snapshot_sha256".into(), c.snapshot_sha256.clone().into());
        if c.forwarder_url.is_empty() {
            config.insert("transport".into(), "raw".into());
        } else {
            config.insert("forwarder_url".into(), c.forwarder_url.clone().into());
            config.insert("capability".into(), c.forwarder_capability.clone().into());
            config.insert("transport".into(), "wss".into());
        }
        config.insert("i2p_lanes".into(), c.i2p_lanes.into());
        config.insert("i2p_tunnel_length".into(), c.i2p_tunnel_length.into());
        config.insert("i2p_inbound_quantity".into(), c.i2p_inbound_quantity.into());
        config.insert(
            "i2p_outbound_quantity".into(),
            c.i2p_outbound_quantity.into(),
        );
        config.insert("i2p_window_size".into(), c.i2p_window_size.into());
        serde_json::Value::Object(config).to_string()
    }

    pub fn record_call(
        &mut self,
        call_id: &str,
        direction: &str,
        number: &str,
        started_ms: f64,
        duration_seconds: u32,
    ) -> Result<(), JsValue> {
        lanes::validate_call_id(call_id).map_err(js_err)?;
        let number = usercard::phone_number(number, false).map_err(js_err)?;
        if !matches!(direction, "inbound" | "outbound")
            || !(0.0..=9_007_199_254_740_991.).contains(&started_ms)
            || started_ms.fract() != 0.
        {
            return Err(js_err("invalid call history metadata".into()));
        }
        let entry = CallRecord {
            call_id: call_id.into(),
            direction: direction.into(),
            number: number.into(),
            started_ms: started_ms as u64,
            duration_seconds,
        };
        self.inner
            .update(|p| {
                // Updating the same call (for example after BYE) keeps one entry.
                p.call_history.retain(|e| e.call_id != call_id);
                if p.call_history.len() >= 512 {
                    p.call_history.remove(0);
                }
                p.call_history.push(entry);
            })
            .map_err(js_err)
    }
}

#[cfg(test)]
mod tests;
