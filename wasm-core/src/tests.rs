use crate::{audio::Codec, usercard::UserCard, vault::Vault, *};
use base64::prelude::*;
use serde_json::{Value, json};

// RFC 8032 test vector 1. These are test credentials only.
pub(super) const SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ADDRESS: &str = "gem7z2yovuoqqbg3sd5qzb5dhaiit6osezfdo3cbuonanzjsuzaq.b32.i2p";

pub(super) fn fixture() -> Value {
    json!({
        "format":"I2PHONE-CARD-V1","card_id":"card-1001","operator_extension":"1001",
        "default_verified_caller_id":"+15550100000","server_dest_pubkey_b64":BASE64_STANDARD.encode([0;387]),
        "server_b32": ADDRESS, "client_ed25519_seed_hex":SEED,"client_ed25519_pubkey_hex":PUBLIC,
        "sip_password":"private=password", "i2p_lanes":16,"i2p_inbound_quantity":16,"i2p_outbound_quantity":16,
        "i2p_tunnel_length":1,"i2p_window_size":256, "forwarder_url":"wss://router.test/stream",
        "forwarder_capability":BASE64_URL_SAFE_NO_PAD.encode([2;32]),"snapshot_url":"https://router.test/netdb",
        "snapshot_sha256":"ab".repeat(32),
    })
}

fn code(fields: &Value) -> String {
    format!(
        "I2CARD1-{}",
        BASE64_URL_SAFE_NO_PAD.encode(fields.to_string())
    )
}

fn ini(fields: &Value) -> String {
    let mut text = "# i2phone\r\n\r\n".to_string();
    for (k, v) in fields.as_object().unwrap() {
        text.push_str(&format!(
            "{k} = {}\r\n",
            v.as_str().map_or_else(|| v.to_string(), str::to_owned)
        ));
    }
    text
}

pub(super) fn card() -> UserCard {
    UserCard::parse(&code(&fixture())).unwrap()
}

#[test]
fn sha256_base32_and_card_code_match_independent_vectors() {
    assert_eq!(
        compute_b32_from_dest_b64(&BASE64_STANDARD.encode([0; 387])).unwrap(),
        ADDRESS
    );
    let mut fields = fixture();
    let canonical = code(&fields);
    fields.as_object_mut().unwrap().remove("server_b32");
    let text = format!("{}card_code = {canonical}\n", ini(&fields));
    let parsed = UserCard::parse(&text).unwrap();
    assert_eq!(parsed.code().unwrap(), canonical);
    let parsed_again = UserCard::parse(&canonical).unwrap();
    assert!(parsed == parsed_again);
    let view: Value = serde_json::from_str(&parse_usercard(&text, None).unwrap()).unwrap();
    assert_eq!(view["server_b32"], ADDRESS);
    assert_eq!(view["card_code"], canonical);
    assert_eq!(view["i2p_lanes"], 16);
    assert!(usercard::compute_b32("+@").is_err());
}

#[test]
fn malformed_credentials_card_fields_and_disagreeing_claims_fail_closed() {
    for (k, invalid) in [
        ("format", json!("V2")),
        ("client_ed25519_seed_hex", json!("0")),
        ("client_ed25519_pubkey_hex", json!("ff".repeat(32))),
        ("i2p_lanes", json!(15)),
        ("i2p_inbound_quantity", json!(1)),
        ("i2p_outbound_quantity", json!(0)),
        ("i2p_tunnel_length", json!(0)),
        ("i2p_window_size", json!(255)),
        ("operator_extension", json!("1001|2")),
        ("server_b32", json!("")),
        ("server_b32", Value::Null),
        ("server_dest_pubkey_b64", json!("aGVsbG8=")),
        ("default_verified_caller_id", json!("+4930\r\nX:1")),
        ("forwarder_url", json!("ws://remote.test")),
        ("snapshot_url", json!("https://u:p@example.com")),
        ("snapshot_sha256", json!("f")),
        ("forwarder_capability", json!("f")),
    ] {
        let mut f = fixture();
        f[k] = invalid;
        assert!(UserCard::parse(&code(&f)).is_err(), "{k}");
    }
    let mut f = fixture();
    f["default_verified_caller_id"] = json!("123456");
    let text = format!("{}card_code={}\n", ini(&fixture()), code(&f));
    assert!(UserCard::parse(&text).is_err());
    assert!(UserCard::parse(&(ini(&f) + "format=I2PHONE-CARD-V1")).is_err());
    assert!(UserCard::parse("I2CARD1-a=b").is_err());
}

#[test]
fn raw_card_without_forwarder_parses_and_emits_direct_sockets_config() {
    let mut fields = fixture();
    let obj = fields.as_object_mut().unwrap();
    obj.remove("forwarder_url");
    obj.remove("forwarder_capability");
    let session = VaultSession::create_profile(&code(&fields), "profile-pass", None).unwrap();
    let config: Value = serde_json::from_str(&session.network_config_json()).unwrap();
    assert_eq!(config["transport"], "raw");
    assert!(config.get("forwarder_url").is_none());
    assert!(config.get("capability").is_none());
}

#[test]
fn caller_id_and_history_are_persisted_only_inside_authenticated_slots() {
    let mut session =
        VaultSession::create_profile(&code(&fixture()), "profile-pass", None).unwrap();
    let first = session.export_encrypted_slot();
    session
        .update_verified_caller_id(" +493011223344 ")
        .unwrap();
    session
        .record_call("call-2", "outbound", "1002", 120000., 2)
        .unwrap();
    session
        .record_call("call-2", "outbound", "1002", 120000., 8)
        .unwrap();
    let second = session.export_encrypted_slot();
    assert_eq!(second, session.export_encrypted_slot());
    assert_eq!(&second[..8], b"I2PHNBW1");
    for sensitive in [SEED, "+493011223344", "private=password", "call-2"] {
        assert!(
            !second
                .windows(sensitive.len())
                .any(|w| w == sensitive.as_bytes())
        );
    }
    let reopened = VaultSession::unlock_profile("profile-pass", &second, &first).unwrap();
    let view: Value = serde_json::from_str(&reopened.profile_json()).unwrap();
    assert_eq!(view["server_b32"], ADDRESS);
    assert_eq!(view["verified_caller_id"], "+493011223344");
    assert_eq!(view["default_verified_caller_id"], "+15550100000");
    assert_eq!(view["generation"], 4);
    assert_eq!(view["call_history"].as_array().unwrap().len(), 1);
    assert_eq!(view["call_history"][0]["duration_seconds"], 8);
    assert!(!reopened.profile_json().contains(SEED));
}

#[test]
fn torn_slot_is_reported_but_bad_password_and_authenticated_tampering_never_downgrade() {
    use sha2::{Digest, Sha256};
    let first = Vault::create(card(), "old").unwrap().slot;
    let mut other = Vault::create(card(), "new").unwrap();
    other
        .update(|p| p.verified_caller_id = "123456".into())
        .unwrap();
    let second = other.slot;
    let recovered = Vault::open("old", [&first, &second[..second.len() - 1]]).unwrap();
    assert!(recovered.recovered_torn_slot);
    assert_eq!(recovered.generation, 1);
    assert!(Vault::open("old", [&second, &first]).is_err());
    assert_eq!(Vault::open("new", [&first, &second]).unwrap().generation, 2);
    for i in [8, 60, 119, 130] {
        let mut tampered = second.clone();
        tampered[i] ^= 4;
        let tail = tampered.len() - 32;
        let digest = Sha256::digest(&tampered[..tail]);
        tampered[tail..].copy_from_slice(&digest);
        assert!(Vault::open("new", [&first, &tampered]).is_err());
    }
    let fork = Vault::create(card(), "old").unwrap().slot;
    assert!(Vault::open("old", [&first, &fork]).is_err());
    assert!(Vault::open("old", [&[], &[]]).is_err());
}

#[test]
fn g711_matches_wire_vectors_and_all_codewords_decode_with_correct_sign() {
    // PCM to wire vectors using G.711 segment boundaries (SoX/audioop).
    let linear = [
        -32768, -32124, -16384, -1000, -8, 0, 8, 1000, 8192, 16384, 32124, 32767,
    ];
    let mu = [0, 0, 15, 78, 126, 255, 254, 206, 159, 143, 128, 128];
    let a = [42, 42, 58, 122, 85, 213, 213, 250, 181, 165, 170, 170];
    assert_eq!(linear.map(|s| Codec::Pcmu.encode_pcm(s)), mu);
    assert_eq!(linear.map(|s| Codec::Pcma.encode_pcm(s)), a);
    assert_eq!(
        [0, 127, 255, 128, 206, 78].map(|b| Codec::Pcmu.decode_pcm(b)),
        [-32124, 0, 0, 32124, 988, -988]
    );
    assert_eq!(
        [42, 85, 213, 250, 170].map(|b| Codec::Pcma.decode_pcm(b)),
        [-32256, -8, 8, 1008, 32256]
    );
    for codec in [Codec::Pcmu, Codec::Pcma] {
        for byte in 0..=255 {
            let expected = if codec == Codec::Pcmu && byte == 127 {
                255
            } else {
                byte
            };
            assert_eq!(codec.encode_pcm(codec.decode_pcm(byte)), expected);
        }
        assert!(codec.encode(&[0.; 159]).is_err());
        let mut input = [0.; 160];
        input[0] = 1.2;
        input[1] = -1.2;
        let frame = codec.encode(&input).unwrap();
        assert_eq!(frame[0], codec.encode_pcm(i16::MAX));
        assert_eq!(frame[1], codec.encode_pcm(i16::MIN));
        let back = codec.decode(&frame);
        assert!(back[0] > 0.95 && back[1] < -0.95);
    }
}

#[test]
fn v2_pin_encrypted_card_decrypts_only_with_correct_pin() {
    let pin_code = concat!(
        "I2CARD2-STJQSE5DMgABL1uDUrX2zQvk4oK36HmqnSmEN9yR5I8V7a40jozBicnIl_tdG8vJtRkDThlB-9G2t6uHzyXtr45MblE_awyDxLUfEcRnibk6QY-",
        "CYjKG74V5TlDqkcixYyu83SpAxn7dVKQR66h8zWA4xL8wZz87kZjPK6brP-LsQCxzNYxry1pk9hRSW_YIEPKMt3NLPv8w3bOj1FgMxuPfgtnEO9zcYHkkMM",
        "BPDyWdIT1gQzll7E5Z4ZpevCUB_1lNXAdWwjow9BCrGpyPRcvv691vBiot3wImJWgJ0S8oZK_enBkRcsd7jUN23nk0I2ZGFBDS-8evweaCfe6x3rXNPlfv6B",
        "ATrHlXmt5kWKrFfz-A9hfeClF5RD4tAyNqn65ojM5z3kdEOBd3jls7Q1QnrQqrf9Ph_I8sLr4W7HFkNwHPFSQ3OFderZdb4-LuQZcw_BUxYbDyMpFdgmsyGJ",
        "YrFaxi__43d8xOHWQ7mmTDkmg-QpMl3ULhqBXlaYI9hue3v7kFpVbYhHxH3IIolJ2bsJPqFMtnI6Vw39rJ-5FHHpfsi9x47UaeLduiHbchJ5rk0KMVueKi1",
        "hPvD_N8I8HF4gfx37x8whlTzOAL7VFPMBIMwrKOYHpKrWohWlQWRPiuvmGYbA2f9ctr9wDnLH6k5xMXs_f2o5bYRTD-kjUjPAhv-Nvy9mtGkqx-I3iQoEj7U",
        "Oz03_jgsgzCyZntCntvB9bJy40A8Ezyw4yzfGgBAS_UnNJFly_AjXoE3T36-eIzMoSvNYG4BVZv5OTx_gOq1jtDOhG-uliKnOAApXuejTH3GqAIwWbgSr_5",
        "353_2aEgJE34jIRoQMHW-GH6XqZndCbMxLSBTTVNWuG0DHgS3Nuq2w-_heTXb_YEebC5z3NnTOk-ItZvcQGhG4-mkamEppTkdqA_x6a5Gptc2ZhxT1d-OGOT",
        "6vg3nd3Csk-0lqbG3T0Ow-EGBXKYRh7SN5Wvp99xgaPV1hLIEIfNrCVzTXGYpGechSWYsOLWcPE63GhxgESUNu5W_QIR3LfzR8GwBiDzPAcliSaVy2wstKAc",
        "-s6JPOtDY8P-VmGS-vC7GDMFIMAAtpIXnmiYad8_BpzdbMWAiEgludlLGr2UhQY08gGuR41_5Lvs4jAjeyNJHLTL4DJf-H5VmAaKQkK1-h2OOgXrMqC2sukK",
        "I1gA-877PqaTfuyBcsl2Raq8foHDaieBBF0Tf_Oe7ZnSMtSIDeSPebc54_5TQB_M28F6Oe23DLCzgStZ0LecRZ0v2JgQS95ozExFeCVyacYbeyuZ8q7Mrn6F",
        "rdJzKZeJn85zna2jTrHsBrYD2Qv_bEhjPJNMB0Xv7tcjtD5wLIeDbHWCLeYuuAMWkDZ0Ni3Y9vEyTBplYIw6mRONe8FZ8cCsqOttGi8KNb2-OQ9H98Yg0PG",
        "2-FgbxJo87ElTAOREKYPLtWRMQLOra95fReq-RPlSRqBxzHb4e2yauNcLbwrYbwuPlAixhA9ht2aLN5ZbxXBiaxlI_h2rQrYHIEzY9XDtLbrDAL1Om7Ajz6q",
        "KwC8jQhNci9E1RDmuu7WBaZ4djxfj1K4DF4bZJa6QXRqyZRB6RXk_omHJS4SU6bqM2Ftt8ctufb-vhhQ7M2gMWMGdXTWQSstwJK2EeJD6w1HLGteSKAz8Fm",
        "OIXC8KfQa2aMbemjS3UAbM0gDHl6JiFJCTh4FUIJOxf7axz9rJI818KeZXRNZFtwF66Ntng3QZk2Syf82Z7mOPwN-zPghkk-YRpwAPvwJT6IHfKGtz4zS4e",
        "8wrf_uVqIxXNPCSRoEaylvhogUlnwTYZI5ZtFVNIFfkhFJl64kndZlRkT2iPCD9RMYHGe2QNbQHTzEB_aj00RyOJ6RlBBilDYt5oa_Srx1qM-3bTPDSTokl7",
        "_N0HkTyqVPKGw"
    );
    assert!(UserCard::requires_pin(pin_code));
    assert!(UserCard::parse_with_pin(pin_code, None).is_err());
    assert!(UserCard::parse_with_pin(pin_code, Some("wrong-pin")).is_err());
    let parsed = UserCard::parse_with_pin(pin_code, Some("demo-pin-123")).unwrap();
    let view = parsed.summary();
    assert_eq!(view["operator_extension"], "1001");
    assert_eq!(view["default_verified_caller_id"], "+15550100000");
}

#[test]
fn engine_reports_the_wan_jitter_budget_and_refuses_lanes_that_cannot_write() {
    let mut engine = crate::lanes::SoftphoneEngine::from_card(&card()).unwrap();
    let report: serde_json::Value = serde_json::from_str(&engine.telemetry_json()).unwrap();
    assert_eq!(report["max_buffered_frames"], 64);
    assert_eq!(report["jitter_window_ms"], 450);
    for counter in [
        "reordered_frames",
        "lost_frames",
        "dropped_frames",
        "queued_frames",
    ] {
        assert_eq!(report[counter], 0, "{counter}");
    }
    assert_eq!(report["redundant_lanes"], false);
    // No lane is authenticated yet: nothing is encoded and no sequence is used.
    assert_eq!(engine.next_audio_lane(u16::MAX), None);
    assert!(
        engine
            .encode_audio_on_lanes(&[0.; 160], u16::MAX)
            .unwrap()
            .is_empty()
    );
    engine.skip_audio_frame();
    engine.set_redundant_lanes(true);
    let report: serde_json::Value = serde_json::from_str(&engine.telemetry_json()).unwrap();
    assert_eq!(report["next_sequence"], 0);
    assert_eq!(report["redundant_lanes"], true);
}

#[test]
fn public_card_keeps_destination_and_rejects_private_bootstrap_fields() {
    let mut fields = fixture();
    let obj = fields.as_object_mut().unwrap();
    for key in [
        "forwarder_url",
        "forwarder_capability",
        "snapshot_url",
        "snapshot_sha256",
    ] {
        obj.remove(key);
    }
    fields["bootstrap_mode"] = json!("public");
    let card = UserCard::parse(&code(&fields)).unwrap();
    assert_eq!(card.server_b32.as_deref(), Some(ADDRESS));
    assert!(UserCard::parse(&card.code().unwrap()).unwrap() == card);
    fields["snapshot_url"] = json!("https://private.test/snapshot");
    assert!(UserCard::parse(&code(&fields)).is_err());
}
