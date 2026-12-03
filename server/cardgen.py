"""Create, encrypt, and inspect I2PHONE-CARD-V1 and I2PHONE-CARD-V2 credentials."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import struct
import tempfile

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


CONFIG = dict(i2p_lanes=16, i2p_inbound_quantity=16, i2p_outbound_quantity=16,
              i2p_tunnel_length=1, i2p_window_size=256)
PREFIX_V1 = "I2CARD1-"
PREFIX_V2 = "I2CARD2-"
V2_MAGIC = b"I2PHNC2\x00"
MODE_SEALED = 0x00
MODE_PIN = 0x01
SEALED_CONTEXT = b"i2phone/card-v2/sealed:"
ARGON_TIME_COST = 2
ARGON_MEMORY_KIB = 8192
ARGON_PARALLELISM = 1
DEFAULT_CID = "+15550100000"


def _rotl32(value, shift):
    return ((value << shift) & 0xFFFFFFFF) | (value >> (32 - shift))


def _quarter_round(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotl32(state[b] ^ state[c], 7)


def _hchacha20(key, nonce16):
    if len(key) != 32 or len(nonce16) != 16:
        raise ValueError("invalid HChaCha20 key or nonce length")
    state = list(struct.unpack("<4I8I4I", b"expand 32-byte k" + key + nonce16))
    for _ in range(10):
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<8I", *state[0:4], *state[12:16])


def xchacha20_poly1305_encrypt(key, nonce24, plaintext, aad=b""):
    subkey = _hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(subkey).encrypt(b"\x00\x00\x00\x00" + nonce24[16:24], plaintext, aad)


def xchacha20_poly1305_decrypt(key, nonce24, ciphertext, aad=b""):
    subkey = _hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(subkey).decrypt(b"\x00\x00\x00\x00" + nonce24[16:24], ciphertext, aad)


def _v2_key(mode, salt, pin=None):
    if mode == MODE_SEALED:
        return hashlib.sha256(SEALED_CONTEXT + salt).digest()
    if mode == MODE_PIN:
        if not pin:
            raise ValueError("card PIN or passphrase is required to unlock this encrypted card")
        return hash_secret_raw(
            secret=pin.encode("utf-8"),
            salt=salt,
            time_cost=ARGON_TIME_COST,
            memory_cost=ARGON_MEMORY_KIB,
            parallelism=ARGON_PARALLELISM,
            hash_len=32,
            type=Type.ID,
        )
    raise ValueError("unsupported encrypted card mode")


def destination_bytes(destination):
    # Accept standard Base64 and the I2P alphabet commonly returned by SAM.
    value = destination.replace("-", "+").replace("~", "/").replace("_", "/")
    return base64.b64decode(value + "=" * (-len(value) % 4), validate=True)


def server_b32(destination):
    digest = hashlib.sha256(destination_bytes(destination)).digest()
    return base64.b32encode(digest).decode().lower().rstrip("=") + ".b32.i2p"


def number(value):
    if not isinstance(value, str) or not re.fullmatch(r"\+?[0-9]{1,20}", value):
        raise ValueError("expected digits with an optional leading +")
    return value


def public_key(seed):
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed)).public_key()
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def encode_code(card):
    payload = json.dumps(card, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    return PREFIX_V1 + base64.urlsafe_b64encode(payload).decode().rstrip("=")


def encrypt_code(card, pin=None, sealed=False):
    card = validate(dict(card))
    if sealed:
        mode = MODE_SEALED
    else:
        if not pin:
            raise ValueError("a PIN is required unless sealed=True")
        mode = MODE_PIN
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(24)
    header = V2_MAGIC + bytes([mode]) + salt + nonce
    key = _v2_key(mode, salt, pin)
    plaintext = json.dumps(card, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sealed_payload = xchacha20_poly1305_encrypt(key, nonce, plaintext, header)
    return PREFIX_V2 + base64.urlsafe_b64encode(header + sealed_payload).decode().rstrip("=")


BOOTSTRAP_FIELDS = ("forwarder_url", "forwarder_capability", "snapshot_url", "snapshot_sha256")


def public_bootstrap_card(card):
    """Export a handset credential containing only the I2P service destination."""
    fields = {k: v for k, v in card.items() if k not in BOOTSTRAP_FIELDS}
    return validate(dict(fields, bootstrap_mode="public", sip_password="gateway-managed"))


def validate(card):
    if card["format"] != "I2PHONE-CARD-V1" or not re.fullmatch(r"[0-9]{1,16}", card["operator_extension"]):
        raise ValueError("invalid card format or extension")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", card["card_id"]):
        raise ValueError("invalid card identifier")
    raw = destination_bytes(card["server_dest_pubkey_b64"])
    if len(raw) < 387 or len(raw) != 387 + int.from_bytes(raw[385:387], "big"):
        raise ValueError("expected a complete public I2P Destination")
    expected = server_b32(card["server_dest_pubkey_b64"])
    if card.get("server_b32", expected) != expected:
        raise ValueError("server_b32 differs from the Destination")
    number(card["default_verified_caller_id"])
    if not re.fullmatch(r"[0-9a-f]{64}", card["client_ed25519_seed_hex"]):
        raise ValueError("invalid client seed")
    if public_key(card["client_ed25519_seed_hex"]) != card["client_ed25519_pubkey_hex"]:
        raise ValueError("client key mismatch")
    if not card["sip_password"]:
        raise ValueError("invalid card credentials")
    for key, value in CONFIG.items():
        if card.get(key) != value:
            raise ValueError("unsupported tunnel parameters")
    if "bootstrap_mode" in card:
        if card["bootstrap_mode"] != "public" or any(key in card for key in BOOTSTRAP_FIELDS):
            raise ValueError("invalid public bootstrap card")
        return card
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", card["forwarder_capability"]):
        raise ValueError("invalid card credentials")
    if not re.fullmatch(r"[0-9a-f]{64}", card["snapshot_sha256"]):
        raise ValueError("invalid snapshot digest")
    for key in ("forwarder_url", "snapshot_url"):
        if not card.get(key):
            raise ValueError("missing " + key)
    return card


def decode_code(code, pin=None):
    if code.startswith(PREFIX_V2):
        data = code[len(PREFIX_V2):]
        if not data or not re.fullmatch(r"[A-Za-z0-9_-]+", data):
            raise ValueError("invalid encrypted card code")
        blob = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
        if len(blob) < 49 + 16 or blob[:8] != V2_MAGIC:
            raise ValueError("malformed encrypted card payload")
        mode = blob[8]
        salt = blob[9:25]
        nonce = blob[25:49]
        header = blob[:49]
        key = _v2_key(mode, salt, pin)
        try:
            plaintext = xchacha20_poly1305_decrypt(key, nonce, blob[49:], header)
        except Exception as exc:
            raise ValueError("failed to decrypt card (wrong PIN or tampered payload)") from exc
        card = json.loads(plaintext.decode("utf-8"))
        if not isinstance(card, dict):
            raise ValueError("invalid decrypted card object")
        for key_name in CONFIG:
            if isinstance(card.get(key_name), str) and re.fullmatch("[0-9]+", card[key_name]):
                card[key_name] = int(card[key_name])
        return validate(card)

    if not code.startswith(PREFIX_V1) or not re.fullmatch(r"[A-Za-z0-9_-]+", code[len(PREFIX_V1):]):
        raise ValueError("invalid card code")
    data = code[len(PREFIX_V1):]
    card = json.loads(base64.urlsafe_b64decode(data + "=" * (-len(data) % 4)))
    if not isinstance(card, dict) or encode_code(card) != code:
        raise ValueError("noncanonical card code")
    for key in CONFIG:
        if isinstance(card.get(key), str) and re.fullmatch("[0-9]+", card[key]):
            card[key] = int(card[key])
    return validate(card)


def card_requires_pin(text):
    stripped = text.strip()
    if stripped.startswith(PREFIX_V2):
        code = stripped
    else:
        fields = {}
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith("#") or "=" not in line:
                continue
            key, value = (part.strip() for part in line.split("=", 1))
            fields[key] = value
        code = fields.get("card_code", "")
    if not code.startswith(PREFIX_V2):
        return False
    data = code[len(PREFIX_V2):]
    blob = base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
    return len(blob) >= 49 and blob[:8] == V2_MAGIC and blob[8] == MODE_PIN


def parse_card(text, pin=None):
    if text.strip().startswith((PREFIX_V1, PREFIX_V2)):
        return decode_code(text.strip(), pin=pin)
    fields = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if key in fields:
            raise ValueError("duplicate card field")
        fields[key] = int(value) if key in CONFIG else value
    fmt = fields.get("format")
    code = fields.get("card_code")
    if fmt == "I2PHONE-CARD-V2" or (isinstance(code, str) and code.startswith(PREFIX_V2)):
        if fmt != "I2PHONE-CARD-V2" or not code or not code.startswith(PREFIX_V2):
            raise ValueError("invalid I2PHONE-CARD-V2 envelope")
        # Refuse plaintext secrets alongside an encrypted card envelope.
        forbidden = {
            "forwarder_url", "snapshot_url", "server_b32", "server_dest_pubkey_b64",
            "client_ed25519_seed_hex", "sip_password", "forwarder_capability",
        }
        if forbidden & set(fields):
            raise ValueError("plaintext endpoint or credential leaked in V2 card text")
        card = decode_code(code, pin=pin)
        if fields.get("card_id") and fields["card_id"] != card["card_id"]:
            raise ValueError("V2 card_id disagrees with encrypted payload")
        if fields.get("operator_extension") and fields["operator_extension"] != card["operator_extension"]:
            raise ValueError("V2 operator_extension disagrees with encrypted payload")
        return card
    fields.pop("card_code", None)
    if code and decode_code(code) != fields:
        raise ValueError("text and card code disagree")
    return validate(fields)


def card_text(card, pin=None, sealed=False):
    if pin is None and not sealed:
        return "# i2phone Virtual Phone Card (v1)\n" + "".join(
            f"{k} = {v}\n" for k, v in card.items()) + f"card_code = {encode_code(card)}\n"
    return encrypt_code(card, pin=pin, sealed=sealed) + "\n"


def generate(extension, destination, forwarder_url=None, capability=None, snapshot_url=None, snapshot_sha256=None,
             caller_id=DEFAULT_CID, sip_password=None):
    bootstrap = dict(zip(BOOTSTRAP_FIELDS, (forwarder_url, capability, snapshot_url, snapshot_sha256)))
    if all(value is None for value in bootstrap.values()):
        bootstrap = {"bootstrap_mode": "public"}
    elif any(value is None for value in bootstrap.values()):
        raise ValueError("incomplete card bootstrap")
    seed = secrets.token_hex(32)
    return validate(dict(format="I2PHONE-CARD-V1", card_id="card-" + extension,
                         operator_extension=extension, default_verified_caller_id=caller_id,
                         server_dest_pubkey_b64=destination, server_b32=server_b32(destination),
                         client_ed25519_seed_hex=seed, client_ed25519_pubkey_hex=public_key(seed),
                         sip_password=sip_password or secrets.token_urlsafe(24), **CONFIG, **bootstrap))


def private_write(path, content):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as tmp:
        try:
            tmp.write(content)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def provision(registry, output, card, sip_user=None, pin=None, sealed=False, trial=False):
    """Publish card before authorizing it. Retrying recovers an interrupted issuance."""
    registry, output = Path(registry), Path(output)
    registry.parent.mkdir(parents=True, exist_ok=True)
    with open(str(registry) + ".lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        records = json.loads(registry.read_text()) if registry.exists() else {}
        ext = card["operator_extension"]
        updated = False
        if output.exists():
            raw_existing = output.read_text()
            existing_is_v1 = not raw_existing.strip().startswith(PREFIX_V2) and "I2PHONE-CARD-V2" not in raw_existing
            existing = parse_card(raw_existing, pin=pin)
            if any(existing[k] != card[k] for k in ("operator_extension", "server_b32")):
                raise ValueError("existing card belongs to another extension or destination")
            merged = dict(existing)
            # Preserve historical issuer files when the host stops supplying bootstrap.
            refresh = ["default_verified_caller_id"]
            if "bootstrap_mode" not in card:
                refresh.extend(BOOTSTRAP_FIELDS)
                if merged.pop("bootstrap_mode", None) is not None:
                    updated = True
            for key in refresh:
                if merged.get(key) != card.get(key):
                    merged[key] = card[key]
                    updated = True
            if existing_is_v1 and (pin is not None or sealed):
                updated = True
            # A card kept under another envelope is rewritten: PIN-encrypted to
            # sealed (the PIN only opens the old file), or sealed to PIN.
            if not existing_is_v1 and card_requires_pin(raw_existing) != (pin is not None and not sealed):
                updated = True
            card = validate(merged)
        record = dict(client_pubkey_hex=card["client_ed25519_pubkey_hex"], sip_user=sip_user or ext,
                      sip_password=card["sip_password"], card_id=card["card_id"])
        previous = records.get(ext, {})
        if previous and any(previous.get(key) != value for key, value in record.items()):
            raise ValueError("extension already belongs to another credential")
        if not output.exists() or updated:
            private_write(output, card_text(card, pin=pin, sealed=sealed))
        record = {**previous, **record}
        if trial:
            record["trial"] = True
            if not record.get("gateway_sip_password"):
                record["gateway_sip_password"] = secrets.token_urlsafe(32)
        records[ext] = record
        private_write(registry, json.dumps(records, indent=2) + "\n")
    return card


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    b32 = commands.add_parser("b32")
    b32.add_argument("destination")
    inspect = commands.add_parser("inspect")
    inspect.add_argument("card", type=Path)
    inspect.add_argument("--pin")
    inspect.add_argument("--pin-file", type=Path)
    export = commands.add_parser("export-public")
    export.add_argument("card", type=Path)
    export.add_argument("output", type=Path)
    create = commands.add_parser("generate")
    create.add_argument("--extension", required=True)
    create.add_argument("--server-dest-pubkey-b64", required=True)
    create.add_argument("--forwarder-url", required=True)
    create.add_argument("--capability-file", type=Path, required=True)
    create.add_argument("--snapshot-url", required=True)
    create.add_argument("--snapshot-sha256", required=True)
    create.add_argument("--default-verified-caller-id", default=DEFAULT_CID)
    create.add_argument("--sip-user")
    create.add_argument("--pin")
    create.add_argument("--pin-file", type=Path)
    create.add_argument("--sealed", action="store_true")
    create.add_argument("--output", type=Path, default=Path("usercard.txt"))
    create.add_argument("--authorized-cards", type=Path, default=Path("authorized-cards.json"))
    args = parser.parse_args()
    if args.action == "b32":
        print(server_b32(args.destination))
    elif args.action == "export-public":
        if args.card.resolve() == args.output.resolve():
            parser.error("choose an output separate from the PBX source credential")
        card = public_bootstrap_card(parse_card(args.card.read_text()))
        private_write(args.output, card_text(card, sealed=True))
    elif args.action == "inspect":
        pin = args.pin or (args.pin_file.read_text().strip() if args.pin_file else None)
        card = parse_card(args.card.read_text(), pin=pin)
        print(card["operator_extension"], server_b32(card["server_dest_pubkey_b64"]))
    else:
        pin = args.pin or (args.pin_file.read_text().strip() if args.pin_file else None)
        card = generate(args.extension, args.server_dest_pubkey_b64, args.forwarder_url,
                        args.capability_file.read_text().strip(), args.snapshot_url,
                        args.snapshot_sha256, args.default_verified_caller_id)
        provision(args.authorized_cards, args.output, card, args.sip_user, pin=pin, sealed=args.sealed or pin is None)
        print(f"Operator {args.extension} card and code saved to {args.output}")


if __name__ == "__main__":
    main()
