//! The browser transport opens a stream per lane to server_b32. A lane becomes
//! eligible for media only after the matching AUTH_OK arrives on that stream.
use std::collections::{HashMap, VecDeque};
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
// Sized for WAN paths where one lane can stall behind a TCP retransmission.
const JITTER_WINDOW: Duration = Duration::from_millis(450);
const MAX_BUFFERED_FRAMES: usize = 64;
const RECENT_FRAMES: usize = 256;
const ALL_LANES: u16 = u16::MAX;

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
    timestamp: u32,
    payload: [u8; FRAME_SAMPLES],
    arrival: Instant,
}

impl Pending {
    /// Identity of a frame. Redundant copies of one frame share it.
    fn identity(&self) -> (u32, u8, u64) {
        // FNV-1a over the payload.
        let digest = self.payload.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
        });
        (self.timestamp, self.codec as u8, digest)
    }
}

#[derive(Default)]
struct Jitter {
    next: u32,
    queued: HashMap<u32, Pending>,
    // Frames already handed to playout, so a late redundant copy is recognized.
    recent: VecDeque<(u32, (u32, u8, u64))>,
    newest: Option<u32>,
    reordered: u64,
    skipped: u64,
    discontinuity: bool,
    dropped: u64,
}

impl Jitter {
    fn insert(&mut self, seq: u32, packet: Pending) {
        // An identical copy of a queued or played frame is the redundant lane
        // doing its job. It is not loss and not reordering.
        let identity = packet.identity();
        if let Some(queued) = self.queued.get(&seq) {
            if queued.identity() != identity {
                self.dropped += 1;
            }
            return;
        }
        if let Some((_, played)) = self.recent.iter().rev().find(|(s, _)| *s == seq) {
            if *played != identity {
                self.dropped += 1;
            }
            return;
        }
        let distance = seq.wrapping_sub(self.next);
        // Serial number arithmetic also rejects packets older than playout.
        if distance >= 1 << 31 {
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
        match self.newest {
            Some(newest) if newest.wrapping_sub(seq) < 1 << 31 => self.reordered += 1,
            _ => self.newest = Some(seq),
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
        self.discontinuity = self.recent.back().is_some_and(|(seq, (stamp, _, _))| {
            self.next != seq.wrapping_add(1)
                || packet.timestamp != stamp.wrapping_add(FRAME_SAMPLES as u32)
        });
        if self.recent.len() == RECENT_FRAMES {
            self.recent.pop_front();
        }
        self.recent.push_back((self.next, packet.identity()));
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
    // Capture clock. It keeps running while no lane can take a frame.
    capture_timestamp: u32,
    redundant_lanes: bool,
    codec: Codec,
    jitter: Jitter,
}

impl SoftphoneEngine {
    pub(crate) fn from_card(card: &UserCard) -> Result<Self, String> {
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
            capture_timestamp: 0,
            redundant_lanes: false,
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
        self.auth_with_token(lane_id, timestamp_ms, None)
    }

    fn auth_with_token(
        &mut self,
        lane_id: u8,
        timestamp_ms: u64,
        resume: Option<&str>,
    ) -> Result<Vec<u8>, String> {
        self.lane(lane_id)?;
        let nonce = hex::encode(random_array::<16>()?);
        let mut signed = format!(
            "I2PHONE/1|{}|{lane_id}|{}|{timestamp_ms}|{nonce}",
            self.session_id, self.extension
        );
        if let Some(token) = resume {
            if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("invalid control resume token".into());
            }
            signed.push_str("|RESUME1|");
            signed.push_str(token);
        }
        let mut auth = json!({
            "type": "AUTH", "protocol": "I2PHONE/1", "session_id": self.session_id,
            "lane_id": lane_id, "total_lanes": MAX_CONCURRENT_STREAMS,
            "operator_extension": self.extension, "timestamp_ms": timestamp_ms, "nonce_hex": nonce,
            "client_pubkey_hex": hex::encode(self.key.verifying_key().as_bytes()),
            "signature_hex": hex::encode(self.key.sign(signed.as_bytes()).to_bytes()),
        });
        if let Some(token) = resume {
            auth["resume_token"] = json!(token);
        }
        let frame = json_frame(None, &auth);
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
        self.capture_timestamp = 0;
        self.cursor = 0;
        self.jitter = Jitter::default();
    }

    fn build_invite(&mut self, id: &str, target: &str, caller: &str) -> Result<Vec<u8>, String> {
        validate_call_id(id)?;
        let target = phone_number(target, false)?;
        let caller = phone_number(caller, true)?;
        let mut invite = json!({
            "type": "INVITE", "call_id": id, "target_number": target, "verified_caller_id": caller,
            "codec": self.codec.name(), "ptime_ms": 20, "lanes": MAX_CONCURRENT_STREAMS
        });
        if self.redundant_lanes {
            invite["redundant_lanes"] = true.into();
        }
        let frame = self.control(invite)?;
        self.reset_media();
        Ok(frame)
    }

    /// The authenticated lane the next frame would use among the writable ones.
    fn next_lane(&self, writable_mask: u16) -> Option<usize> {
        (0..MAX_CONCURRENT_STREAMS)
            .map(|i| (self.cursor + i) % MAX_CONCURRENT_STREAMS)
            .find(|i| self.lanes[*i].state == State::Active && writable_mask & (1 << i) != 0)
    }

    fn skip_frame(&mut self) {
        self.capture_timestamp = self.capture_timestamp.wrapping_add(FRAME_SAMPLES as u32);
    }

    /// None when no writable lane exists: the sequence is not consumed, so the
    /// receiver sees no hole, while the capture clock still advances.
    fn encode_on(
        &mut self,
        samples: &[f32],
        writable_mask: u16,
    ) -> Result<Option<Vec<u8>>, String> {
        let Some(lane) = self.next_lane(writable_mask) else {
            self.skip_frame();
            return Ok(None);
        };
        let g711 = self.codec.encode(samples)?;
        let mut frame = Vec::with_capacity(FRAME_SIZE);
        frame.extend_from_slice(&((FRAME_SIZE - 4) as u32).to_be_bytes());
        frame.extend_from_slice(&[2, lane as u8]);
        frame.extend_from_slice(&self.seq.to_be_bytes());
        frame.extend_from_slice(&self.capture_timestamp.to_be_bytes());
        frame.push(self.codec as u8);
        frame.extend_from_slice(&g711);
        self.cursor = (lane + 1) % MAX_CONCURRENT_STREAMS;
        self.seq = self.seq.wrapping_add(1);
        self.skip_frame();
        self.lanes[lane].sent_packets += 1;
        Ok(Some(frame))
    }

    fn encode(&mut self, samples: &[f32]) -> Result<Vec<u8>, String> {
        if self.next_lane(ALL_LANES).is_none() {
            return Err("no authenticated audio lane".into());
        }
        Ok(self.encode_on(samples, ALL_LANES)?.unwrap_or_default())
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
            timestamp: u32::from_be_bytes(body[6..10].try_into().unwrap()),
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
    pub fn resume_auth_frame(&mut self, lane_id: u8, token: &str) -> Result<Vec<u8>, JsValue> {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| js_err("invalid system time".into()))?
            .as_millis();
        self.auth_with_token(lane_id, ms as u64, Some(token))
            .map_err(js_err)
    }
    pub fn register_resumable(&self) -> Result<Vec<u8>, JsValue> {
        self.control(json!({"type":"REGISTER", "control_resume_v1":true}))
            .map_err(js_err)
    }
    pub fn register_with_call_control(&self) -> Result<Vec<u8>, JsValue> {
        self.control(json!({"type":"REGISTER", "control_resume_v1":true, "call_control_v1":true}))
            .map_err(js_err)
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
    /// BYE for a call this engine never joined, such as an inbound INVITE that
    /// arrives during another call. The media state of the active call is kept.
    pub fn decline(&self, call_id: &str) -> Result<Vec<u8>, JsValue> {
        self.call_control("BYE", call_id).map_err(js_err)
    }
    /// Ask the gateway to mirror every frame on a second lane (INVITE redundant_lanes).
    pub fn set_redundant_lanes(&mut self, enabled: bool) {
        self.redundant_lanes = enabled;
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
    /// Lane the next frame would be written to, given a bit mask of lanes
    /// whose sockets can take data now. Undefined when none qualifies.
    pub fn next_audio_lane(&self, writable_mask: u16) -> Option<u8> {
        self.next_lane(writable_mask).map(|lane| lane as u8)
    }
    /// Like encode_audio, restricted to writable lanes. Returns an empty packet
    /// and consumes no sequence number when no lane is writable.
    pub fn encode_audio_on_lanes(
        &mut self,
        samples: &[f32],
        writable_mask: u16,
    ) -> Result<Vec<u8>, JsValue> {
        self.encode_on(samples, writable_mask)
            .map(Option::unwrap_or_default)
            .map_err(js_err)
    }
    /// Account for a captured frame that was not sent, keeping timestamps continuous.
    pub fn skip_audio_frame(&mut self) {
        self.skip_frame();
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
    /// Whether the last nonempty pull followed a sequence or sample-clock gap.
    pub fn playout_discontinuity(&self) -> bool {
        self.jitter.discontinuity
    }
    pub fn telemetry_json(&self) -> String {
        json!({"lanes":self.lanes, "active_lanes":self.lanes.iter().filter(|l| l.state == State::Active).count(),
            "queued_frames":self.jitter.queued.len(),"lost_frames":self.jitter.skipped,
            "dropped_frames":self.jitter.dropped,"reordered_frames":self.jitter.reordered,
            "max_buffered_frames":MAX_BUFFERED_FRAMES,"jitter_window_ms":JITTER_WINDOW.as_millis() as u64,
            "redundant_lanes":self.redundant_lanes,"next_sequence":self.seq}).to_string()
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
    fn call_control_registration_only_advertises_features_the_caller_requested() {
        let engine = connected();
        for (wire, resume, control) in [
            (engine.register().unwrap(), None, None),
            (engine.register_resumable().unwrap(), Some(true), None),
            (
                engine.register_with_call_control().unwrap(),
                Some(true),
                Some(true),
            ),
        ] {
            let body = payload(&wire).unwrap();
            assert_eq!(body[0], 1);
            let msg: Value = serde_json::from_slice(&body[1..]).unwrap();
            assert_eq!(msg["type"], "REGISTER");
            assert_eq!(msg["control_resume_v1"].as_bool(), resume);
            assert_eq!(msg["call_control_v1"].as_bool(), control);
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
                timestamp: 0,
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
        // An identical copy is the redundant lane, not a fault.
        j.insert(0, packet(now));
        assert!(
            j.pull(now + JITTER_WINDOW - Duration::from_millis(1))
                .is_none()
        );
        assert!(j.pull(now + JITTER_WINDOW).is_some());
        assert_eq!((j.next, j.skipped, j.dropped), (1, 1, 0));
        // The same copy after playout is still silent. Different content is not.
        j.insert(0, packet(now));
        assert_eq!(j.dropped, 0);
        j.insert(
            0,
            Pending {
                payload: [0x55; 160],
                ..packet(now)
            },
        );
        assert_eq!(j.dropped, 1);
        j.insert(u32::MAX, packet(now));
        assert_eq!((j.dropped, j.reordered), (2, 0));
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
        // The second copy of the frame is a redundant duplicate, not a drop.
        assert_eq!(v["dropped_frames"], 0);
        assert_eq!(v["reordered_frames"], 0);
        assert_eq!(v["max_buffered_frames"], 64);
        assert_eq!(v["jitter_window_ms"], 450);
    }

    #[test]
    fn a_lane_stalled_for_up_to_450_ms_recovers_without_loss_within_64_slots() {
        let mut e = connected();
        let frames: Vec<_> = (0..64).map(|_| e.encode(&[0.25; 160]).unwrap()).collect();
        let start = Instant::now();
        // Frame 0 is stuck behind a retransmission while 63 later frames arrive.
        for (i, wire) in frames.iter().enumerate().skip(1) {
            e.receive(wire[5], wire, start + Duration::from_millis(i as u64 * 5))
                .unwrap();
        }
        assert_eq!(e.jitter.queued.len(), 63);
        assert!(e.jitter.pull(start + Duration::from_millis(449)).is_none());
        e.receive(frames[0][5], &frames[0], start + Duration::from_millis(449))
            .unwrap();
        for wire in &frames {
            let packet = e.jitter.pull(start + Duration::from_millis(449)).unwrap();
            assert_eq!(packet.timestamp.to_be_bytes(), wire[10..14]);
        }
        assert_eq!(
            (e.jitter.skipped, e.jitter.dropped, e.jitter.reordered),
            (0, 0, 1)
        );

        // Past the window the hole is skipped and counted as lost exactly once.
        let late = e.encode(&[0.25; 160]).unwrap();
        let next = e.encode(&[0.25; 160]).unwrap();
        let arrival = Instant::now();
        e.receive(next[5], &next, arrival).unwrap();
        assert!(
            e.jitter
                .pull(arrival + Duration::from_millis(449))
                .is_none()
        );
        assert!(e.jitter.pull(arrival + JITTER_WINDOW).is_some());
        e.receive(late[5], &late, arrival + JITTER_WINDOW).unwrap();
        assert_eq!((e.jitter.skipped, e.jitter.dropped), (1, 1));
    }

    #[test]
    fn redundant_lane_copies_are_deduplicated_before_and_after_playout() {
        let mut e = connected();
        let now = Instant::now();
        let copy_of = |wire: &[u8]| {
            let mut copy = wire.to_vec();
            copy[5] = (wire[5] + 8) % 16;
            copy
        };
        let mut played = 0;
        for n in 0..48u32 {
            let wire = e.encode(&[(n as f32) / 64.; 160]).unwrap();
            let copy = copy_of(&wire);
            if n % 2 == 0 {
                // Both copies arrive before playout, secondary first.
                e.receive(copy[5], &copy, now).unwrap();
                e.receive(wire[5], &wire, now).unwrap();
                assert!(e.jitter.pull(now).is_some());
            } else {
                // The secondary arrives after the primary was already played.
                e.receive(wire[5], &wire, now).unwrap();
                assert!(e.jitter.pull(now).is_some());
                e.receive(copy[5], &copy, now).unwrap();
            }
            played += 1;
            assert!(e.jitter.pull(now).is_none());
        }
        assert_eq!(played, 48);
        assert_eq!(e.jitter.next, 48);
        assert_eq!(
            (e.jitter.dropped, e.jitter.reordered, e.jitter.skipped),
            (0, 0, 0)
        );
        // A different frame claiming a played sequence is still rejected.
        let mut forged = e.encode(&[0.5; 160]).unwrap();
        forged[6..10].copy_from_slice(&3u32.to_be_bytes());
        e.receive(forged[5], &forged, now).unwrap();
        assert_eq!(e.jitter.dropped, 1);
        // The history is per call.
        e.bye("call-1").unwrap();
        assert!(e.jitter.recent.is_empty());
    }

    #[test]
    fn frames_are_only_encoded_for_writable_lanes_and_never_burn_a_sequence() {
        let mut e = connected();
        assert_eq!(e.next_audio_lane(0), None);
        assert_eq!(e.encode_on(&[0.; 160], 0).unwrap(), None);
        assert_eq!(e.encode_on(&[0.; 160], 0).unwrap(), None);
        assert_eq!(e.seq, 0);
        assert!(e.lanes.iter().all(|l| l.sent_packets == 0));

        // Only lanes 5 and 9 can take data: the cursor walks just those.
        let mask = 1 << 5 | 1 << 9;
        assert_eq!(e.next_audio_lane(mask), Some(5));
        let first = e.encode_on(&[0.; 160], mask).unwrap().unwrap();
        assert_eq!((first[5], &first[6..10]), (5, &0u32.to_be_bytes()[..]));
        // Two skipped captures moved the timestamp, not the sequence.
        assert_eq!(first[10..14], 320u32.to_be_bytes());
        let second = e.encode_on(&[0.; 160], mask).unwrap().unwrap();
        assert_eq!((second[5], &second[6..10]), (9, &1u32.to_be_bytes()[..]));
        assert_eq!(second[10..14], 480u32.to_be_bytes());
        assert_eq!(e.encode_on(&[0.; 160], mask).unwrap().unwrap()[5], 5);

        // A writable but unauthenticated lane is never chosen.
        e.close_lane(9).unwrap();
        assert_eq!(e.next_audio_lane(1 << 9), None);
        assert_eq!(e.encode_on(&[0.; 160], 1 << 9).unwrap(), None);
        assert_eq!(e.seq, 3);
        assert_eq!(e.lanes[5].sent_packets + e.lanes[9].sent_packets, 3);
        // The compatible entry point still uses every authenticated lane.
        assert_eq!(e.encode(&[0.; 160]).unwrap()[6..10], 3u32.to_be_bytes());

        e.set_redundant_lanes(true);
        let invite = e.build_invite("call-2", "1002", "123456").unwrap();
        let msg: Value = serde_json::from_slice(&invite[5..]).unwrap();
        assert_eq!(msg["redundant_lanes"], true);
    }
}
