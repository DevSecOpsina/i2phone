//! The browser transport opens a stream per lane to server_b32. A lane becomes
//! eligible for media only after the matching AUTH_OK arrives on that stream.
use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(target_arch = "wasm32")]
use web_time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{
    VaultSession,
    audio::{Codec, FRAME_SAMPLES},
    js_err, random_array,
    usercard::{UserCard, phone_number},
};
use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use serde_json::{Value, json};
use wasm_bindgen::prelude::*;

pub const MAX_CONCURRENT_STREAMS: usize = 16;
const FRAME_SIZE: usize = 15 + FRAME_SAMPLES;
const JITTER_WINDOW: Duration = Duration::from_millis(150);
const MAX_BUFFERED_FRAMES: usize = 32;

#[derive(Serialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum State {
    #[default]
    Closed,
    Authenticating,
    Active,
}

#[derive(Serialize, Default)]
struct Lane {
    lane_id: u8,
    state: State,
    sent_packets: u64,
    received_packets: u64,
    rtt_ms: Option<u32>,
}

struct Pending {
    codec: Codec,
    payload: [u8; FRAME_SAMPLES],
    arrival: Instant,
}

#[derive(Default)]
struct Jitter {
    next: u32,
    queued: HashMap<u32, Pending>,
    skipped: u64,
    dropped: u64,
}

impl Jitter {
    fn insert(&mut self, seq: u32, packet: Pending) {
        let distance = seq.wrapping_sub(self.next);
        // Serial number arithmetic also rejects packets older than playout.
        if distance >= 1 << 31 || self.queued.contains_key(&seq) {
            self.dropped += 1;
            return;
        }
        if self.queued.len() == MAX_BUFFERED_FRAMES {
            self.dropped += 1;
            let farthest = *self
                .queued
                .keys()
                .max_by_key(|s| s.wrapping_sub(self.next))
                .unwrap();
            if distance >= farthest.wrapping_sub(self.next) {
                return;
            }
            self.queued.remove(&farthest);
        }
        self.queued.insert(seq, packet);
    }

    fn pull(&mut self, now: Instant) -> Option<Pending> {
        if !self.queued.contains_key(&self.next) {
            let oldest = self.queued.values().map(|p| p.arrival).min()?;
            if now.saturating_duration_since(oldest) < JITTER_WINDOW {
                return None;
            }
            let nearest = *self
                .queued
                .keys()
                .min_by_key(|s| s.wrapping_sub(self.next))?;
            self.skipped += u64::from(nearest.wrapping_sub(self.next));
            self.next = nearest;
        }
        let packet = self.queued.remove(&self.next)?;
        self.next = self.next.wrapping_add(1);
        Some(packet)
    }
}

fn json_frame(kind: Option<u8>, data: &Value) -> Vec<u8> {
    let payload = data.to_string();
    let len = payload.len() + usize::from(kind.is_some());
    let mut frame = Vec::with_capacity(4 + len);
    frame.extend_from_slice(&(len as u32).to_be_bytes());
    frame.extend(kind);
    frame.extend_from_slice(payload.as_bytes());
    frame
}

fn payload(frame: &[u8]) -> Result<&[u8], String> {
    if frame.len() < 5
        || frame.len() > 16 * 1024 + 4
        || u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize != frame.len() - 4
    {
        return Err("invalid I2PHONE/1 frame length".into());
    }
    Ok(&frame[4..])
}

pub(crate) fn validate_call_id(id: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err("invalid call ID".into());
    }
    Ok(())
}

#[wasm_bindgen]
pub struct SoftphoneEngine {
    server_b32: String,
    session_id: String,
    extension: String,
    key: SigningKey,
    lanes: [Lane; MAX_CONCURRENT_STREAMS],
    cursor: usize,
    seq: u32,
    codec: Codec,
    jitter: Jitter,
}

impl SoftphoneEngine {
    fn from_card(card: &UserCard) -> Result<Self, String> {
        Ok(Self {
            server_b32: card.server_b32.clone().ok_or("missing server address")?,
            session_id: hex::encode(random_array::<16>()?),
            extension: card.operator_extension.clone(),
            key: card.signing_key()?,
            lanes: std::array::from_fn(|i| Lane {
                lane_id: i as u8,
                ..Lane::default()
            }),
            cursor: 0,
            seq: 0,
            codec: Codec::Pcmu,
            jitter: Jitter::default(),
        })
    }

    fn lane(&mut self, id: u8) -> Result<&mut Lane, String> {
        self.lanes
            .get_mut(usize::from(id))
            .ok_or_else(|| "invalid lane ID".into())
    }

    fn auth_at(&mut self, lane_id: u8, timestamp_ms: u64) -> Result<Vec<u8>, String> {
        self.lane(lane_id)?;
        let nonce = hex::encode(random_array::<16>()?);
        let signed = format!(
            "I2PHONE/1|{}|{lane_id}|{}|{timestamp_ms}|{nonce}",
            self.session_id, self.extension
        );
        let frame = json_frame(
            None,
            &json!({
                "type": "AUTH", "protocol": "I2PHONE/1", "session_id": self.session_id,
                "lane_id": lane_id, "total_lanes": MAX_CONCURRENT_STREAMS,
                "operator_extension": self.extension, "timestamp_ms": timestamp_ms, "nonce_hex": nonce,
                "client_pubkey_hex": hex::encode(self.key.verifying_key().as_bytes()),
                "signature_hex": hex::encode(self.key.sign(signed.as_bytes()).to_bytes()),
            }),
        );
        let lane = self.lane(lane_id)?;
        lane.state = State::Authenticating;
        lane.rtt_ms = None;
        Ok(frame)
    }

    fn accept(&mut self, lane_id: u8, frame: &[u8]) -> Result<(), String> {
        let body = payload(frame)?;
        let ack: Value = serde_json::from_slice(body.strip_prefix(&[1]).unwrap_or(body))
            .map_err(|_| "invalid AUTH_OK JSON")?;
        if self.lane(lane_id)?.state != State::Authenticating
            || ack["type"] != "AUTH_OK"
            || ack["lane_id"].as_u64() != Some(lane_id.into())
            || ack["session_id"] != self.session_id
            || ack["server_b32"] != self.server_b32
        {
            return Err("AUTH_OK does not match lane, session or server".into());
        }
        self.lane(lane_id)?.state = State::Active;
        Ok(())
    }

    fn control(&self, msg: Value) -> Result<Vec<u8>, String> {
        if self.lanes[0].state != State::Active {
            return Err("control lane 0 is disconnected".into());
        }
        Ok(json_frame(Some(1), &msg))
    }

    fn call_control(&self, kind: &str, id: &str) -> Result<Vec<u8>, String> {
        validate_call_id(id)?;
        self.control(json!({"type":kind, "call_id":id}))
    }

    fn reset_media(&mut self) {
        self.seq = 0;
        self.cursor = 0;
        self.jitter = Jitter::default();
    }

    fn build_invite(&mut self, id: &str, target: &str, caller: &str) -> Result<Vec<u8>, String> {
        validate_call_id(id)?;
        let target = phone_number(target, false)?;
        let caller = phone_number(caller, true)?;
        let frame = self.control(json!({
            "type": "INVITE", "call_id": id, "target_number": target, "verified_caller_id": caller,
            "codec": self.codec.name(), "ptime_ms": 20, "lanes": MAX_CONCURRENT_STREAMS
        }))?;
        self.reset_media();
        Ok(frame)
    }

    fn encode(&mut self, samples: &[f32]) -> Result<Vec<u8>, String> {
        let g711 = self.codec.encode(samples)?;
        let lane = (0..MAX_CONCURRENT_STREAMS)
            .map(|i| (self.cursor + i) % MAX_CONCURRENT_STREAMS)
            .find(|i| self.lanes[*i].state == State::Active)
            .ok_or("no authenticated audio lane")?;
        let mut frame = Vec::with_capacity(FRAME_SIZE);
        frame.extend_from_slice(&((FRAME_SIZE - 4) as u32).to_be_bytes());
        frame.extend_from_slice(&[2, lane as u8]);
        frame.extend_from_slice(&self.seq.to_be_bytes());
        frame.extend_from_slice(&self.seq.wrapping_mul(FRAME_SAMPLES as u32).to_be_bytes());
        frame.push(self.codec as u8);
        frame.extend_from_slice(&g711);
        self.cursor = (lane + 1) % MAX_CONCURRENT_STREAMS;
        self.seq = self.seq.wrapping_add(1);
        self.lanes[lane].sent_packets += 1;
        Ok(frame)
    }

    fn receive(&mut self, id: u8, frame: &[u8], now: Instant) -> Result<(), String> {
        let body = payload(frame)?;
        if frame.len() != FRAME_SIZE
            || body[..2] != [2, id]
            || self.lane(id)?.state != State::Active
        {
            return Err("invalid audio frame or inactive lane".into());
        }
        let seq = u32::from_be_bytes(body[2..6].try_into().unwrap());
        let packet = Pending {
            codec: body[10].try_into()?,
            payload: body[11..].try_into().unwrap(),
            arrival: now,
        };
        self.lane(id)?.received_packets += 1;
        self.jitter.insert(seq, packet);
        Ok(())
    }
}

#[wasm_bindgen]
impl SoftphoneEngine {
    #[wasm_bindgen(constructor)]
    pub fn new(vault: &VaultSession) -> Result<SoftphoneEngine, JsValue> {
        Self::from_card(&vault.inner.profile.card).map_err(js_err)
    }
    #[wasm_bindgen(getter)]
    pub fn server_b32(&self) -> String {
        self.server_b32.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn session_id(&self) -> String {
        self.session_id.clone()
    }

    /// Write this complete packet to the specific lane's byte stream.
    pub fn auth_frame(&mut self, lane_id: u8) -> Result<Vec<u8>, JsValue> {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| js_err("invalid system time".into()))?
            .as_millis();
        self.auth_at(lane_id, ms as u64).map_err(js_err)
    }
    pub fn accept_auth_ok(&mut self, lane_id: u8, frame: &[u8]) -> Result<(), JsValue> {
        self.accept(lane_id, frame).map_err(js_err)
    }
    pub fn close_lane(&mut self, lane_id: u8) -> Result<(), JsValue> {
        let lane = self.lane(lane_id).map_err(js_err)?;
        lane.state = State::Closed;
        lane.rtt_ms = None;
        Ok(())
    }
    pub fn set_lane_rtt(&mut self, lane_id: u8, rtt_ms: u32) -> Result<(), JsValue> {
        self.lane(lane_id).map_err(js_err)?.rtt_ms = Some(rtt_ms);
        Ok(())
    }
    /// 0 selects PCMU (default), 1 selects PCMA.
    pub fn set_codec(&mut self, codec_id: u8) -> Result<(), JsValue> {
        self.codec = Codec::try_from(codec_id).map_err(js_err)?;
        Ok(())
    }
    pub fn register(&self) -> Result<Vec<u8>, JsValue> {
        self.control(json!({"type":"REGISTER"})).map_err(js_err)
    }
    pub fn invite(
        &mut self,
        call_id: &str,
        target_number: &str,
        verified_caller_id: &str,
    ) -> Result<Vec<u8>, JsValue> {
        self.build_invite(call_id, target_number, verified_caller_id)
            .map_err(js_err)
    }
    pub fn answer(&mut self, call_id: &str) -> Result<Vec<u8>, JsValue> {
        let frame = self.call_control("ANSWER", call_id).map_err(js_err)?;
        self.reset_media();
        Ok(frame)
    }
    pub fn dtmf(&self, call_id: &str, digit: &str) -> Result<Vec<u8>, JsValue> {
        validate_call_id(call_id).map_err(js_err)?;
        if digit.len() != 1 || !"0123456789ABCD*#".contains(digit) {
            return Err(js_err("invalid DTMF digit".into()));
        }
        self.control(json!({"type":"DTMF", "call_id":call_id,"digit":digit}))
            .map_err(js_err)
    }
    pub fn bye(&mut self, call_id: &str) -> Result<Vec<u8>, JsValue> {
        let frame = self.call_control("BYE", call_id).map_err(js_err)?;
        self.reset_media();
        Ok(frame)
    }
    /// frame[5] identifies the authenticated transport to write.
    pub fn encode_audio(&mut self, samples: &[f32]) -> Result<Vec<u8>, JsValue> {
        self.encode(samples).map_err(js_err)
    }
    pub fn push_audio(&mut self, lane_id: u8, frame: &[u8]) -> Result<(), JsValue> {
        self.receive(lane_id, frame, Instant::now()).map_err(js_err)
    }
    /// Poll on each audio tick, even if no new frames arrived, to expire gaps.
    pub fn pull_audio(&mut self) -> Vec<f32> {
        self.jitter
            .pull(Instant::now())
            .map_or_else(Vec::new, |p| p.codec.decode(&p.payload))
    }
    pub fn telemetry_json(&self) -> String {
        json!({"lanes":self.lanes, "active_lanes":self.lanes.iter().filter(|l| l.state == State::Active).count(),
            "queued_frames":self.jitter.queued.len(),"lost_frames":self.jitter.skipped,
            "dropped_frames":self.jitter.dropped,"next_sequence":self.seq}).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signature;

    fn ack(engine: &SoftphoneEngine, id: u8) -> Vec<u8> {
        json_frame(
            None,
            &json!({"type":"AUTH_OK", "session_id":engine.session_id,
            "lane_id":id,"server_b32":engine.server_b32}),
        )
    }

    fn connected() -> SoftphoneEngine {
        let mut engine = SoftphoneEngine::from_card(&crate::tests::card()).unwrap();
        for id in 0..16 {
            engine.auth_at(id, 12345).unwrap();
            engine.accept(id, &ack(&engine, id)).unwrap();
        }
        engine
    }

    #[test]
    fn all_sixteen_handshakes_verify_the_exact_signed_transcript_and_bind_ack_to_stream() {
        let card = crate::tests::card();
        let public = card.signing_key().unwrap().verifying_key();
        let mut engine = SoftphoneEngine::from_card(&card).unwrap();
        let mut nonces = std::collections::HashSet::new();
        assert!(engine.encode(&[0.; 160]).is_err());
        assert!(engine.auth_at(16, 1).is_err());
        for id in 0..16 {
            let frame = engine.auth_at(id, 123456789).unwrap();
            let msg: Value = serde_json::from_slice(payload(&frame).unwrap()).unwrap();
            let nonce = msg["nonce_hex"].as_str().unwrap();
            assert_eq!(nonce.len(), 32);
            assert!(nonces.insert(nonce.to_owned()));
            assert_eq!(msg["session_id"], engine.session_id);
            assert_eq!(msg["lane_id"], id);
            assert_eq!(msg["total_lanes"], 16);
            assert_eq!(msg["operator_extension"], "1001");
            assert_eq!(msg["client_pubkey_hex"], card.client_ed25519_pubkey_hex);
            let signed = format!(
                "I2PHONE/1|{}|{id}|1001|123456789|{nonce}",
                engine.session_id
            );
            let sig = Signature::from_slice(
                &hex::decode(msg["signature_hex"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
            assert!(public.verify_strict(signed.as_bytes(), &sig).is_ok());
            assert!(
                public
                    .verify_strict(format!("{signed}0").as_bytes(), &sig)
                    .is_err()
            );
            assert!(engine.accept(id, &ack(&engine, (id + 1) % 16)).is_err());
            engine.accept(id, &ack(&engine, id)).unwrap();
        }
    }

    #[test]
    fn controls_carry_validated_caller_id_and_wire_kind_on_lane_zero() {
        let mut e = connected();
        for invalid in [
            "",
            "+",
            "++49123456789",
            "١٢٣٤٥٦٧٨",
            "123456\r\nVia",
            "123 4567",
            "1".repeat(16).as_str(),
        ] {
            assert!(e.build_invite("call-1", "1001", invalid).is_err());
        }
        e.set_codec(1).unwrap();
        let f = e
            .build_invite("call-1", "049301234567", " +15550100000 ")
            .unwrap();
        assert_eq!(f[4], 1);
        let msg: Value = serde_json::from_slice(&f[5..]).unwrap();
        assert_eq!(
            msg,
            json!({"type":"INVITE","call_id":"call-1","target_number":"049301234567",
            "verified_caller_id":"+15550100000","codec":"PCMA","ptime_ms":20,"lanes":16})
        );
        for (kind, wire) in [
            ("REGISTER", e.register().unwrap()),
            ("ANSWER", e.answer("call-1").unwrap()),
            ("DTMF", e.dtmf("call-1", "#").unwrap()),
            ("BYE", e.bye("call-1").unwrap()),
        ] {
            let body = payload(&wire).unwrap();
            assert_eq!(body[0], 1);
            let msg: Value = serde_json::from_slice(&body[1..]).unwrap();
            assert_eq!(msg["type"], kind);
            if kind == "DTMF" {
                assert_eq!(msg["digit"], "#");
            }
        }
        assert!(e.build_invite("call|1", "1001", "123456").is_err());
        assert!(e.build_invite("ok", "123;INVITE", "123456").is_err());
        e.close_lane(0).unwrap();
        assert!(e.build_invite("ok", "1001", "123456").is_err());
    }

    #[test]
    fn two_thousand_four_hundred_frames_stripe_across_sixteen_lanes_and_reassemble_exactly() {
        let mut e = connected();
        let now = Instant::now();
        for start in (0..2400u32).step_by(16) {
            let mut frames = Vec::new();
            for n in start..start + 16 {
                let sample = ((n % 121) as f32 - 60.) / 64.;
                let wire = e.encode(&[sample; 160]).unwrap();
                assert_eq!(wire[5], (n % 16) as u8);
                assert_eq!(wire[6..10], n.to_be_bytes());
                assert_eq!(wire[10..14], (n * 160).to_be_bytes());
                frames.push(wire);
            }
            for wire in frames.iter().rev() {
                e.receive(wire[5], wire, now).unwrap();
            }
            for wire in &frames {
                let packet = e.jitter.pull(now).unwrap();
                assert_eq!(packet.payload.as_slice(), &wire[15..]);
                assert_eq!(
                    packet.codec.decode(&packet.payload)[0],
                    f32::from(Codec::Pcmu.decode_pcm(wire[15])) / 32768.
                );
            }
            assert!(e.jitter.pull(now).is_none());
        }
        assert_eq!(e.jitter.next, 2400);
        assert_eq!(e.jitter.skipped, 0);
        assert_eq!(e.jitter.dropped, 0);
        assert!(
            e.lanes
                .iter()
                .all(|l| l.sent_packets == 150 && l.received_packets == 150)
        );
    }

    #[test]
    fn jitter_expires_holes_bounds_backlog_rejects_duplicates_and_wraps_sequence() {
        fn packet(now: Instant) -> Pending {
            Pending {
                codec: Codec::Pcma,
                payload: [0xd5; 160],
                arrival: now,
            }
        }
        let now = Instant::now();
        let mut j = Jitter {
            next: u32::MAX,
            ..Jitter::default()
        };
        j.insert(0, packet(now));
        j.insert(0, packet(now));
        assert!(j.pull(now + Duration::from_millis(149)).is_none());
        assert!(j.pull(now + JITTER_WINDOW).is_some());
        assert_eq!((j.next, j.skipped, j.dropped), (1, 1, 1));
        j.insert(u32::MAX, packet(now));
        for seq in (2..1000).rev() {
            j.insert(seq, packet(now));
        }
        assert_eq!(j.queued.len(), MAX_BUFFERED_FRAMES);
        j.insert(1, packet(now));
        for _ in 0..MAX_BUFFERED_FRAMES {
            assert!(j.pull(now).is_some());
        }
        assert!(j.pull(now).is_none());
    }

    #[test]
    fn reconnects_only_schedule_healthy_lanes_and_reject_malformed_audio() {
        let mut e = connected();
        for i in 0..16 {
            if i != 3 && i != 13 {
                e.close_lane(i).unwrap();
            }
        }
        e.set_lane_rtt(3, 45).unwrap();
        e.set_codec(1).unwrap();
        let f = e.encode(&[0.; 160]).unwrap();
        assert_eq!(f[5], 3);
        assert_eq!(f[14], 1);
        assert_eq!(e.encode(&[0.; 160]).unwrap()[5], 13);
        let now = Instant::now();
        assert!(e.receive(13, &f, now).is_err());
        for end in 0..f.len() {
            assert!(e.receive(3, &f[..end], now).is_err());
        }
        let mut bad = f.clone();
        bad[14] = 2;
        assert!(e.receive(3, &bad, now).is_err());
        e.receive(3, &f, now).unwrap();
        e.receive(3, &f, now).unwrap();
        assert_eq!(e.pull_audio().len(), 160);
        assert!(e.pull_audio().is_empty());
        let v: Value = serde_json::from_str(&e.telemetry_json()).unwrap();
        assert_eq!(v["lanes"][3]["rtt_ms"], 45);
        assert_eq!(v["active_lanes"], 2);
        assert_eq!(v["dropped_frames"], 1);
    }
}
