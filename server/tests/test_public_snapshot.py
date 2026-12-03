import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import pytest


def load_publisher(monkeypatch):
    deploy = Path(__file__).resolve().parents[1] / 'deploy'
    monkeypatch.syspath_prepend(str(deploy))
    spec = importlib.util.spec_from_file_location('public_snapshot_under_test', deploy / 'public_snapshot.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fixture_key():
    # Public test vector, never use this key for an actual deployment.
    seed = bytes(32)
    key = Ed25519PrivateKey.from_private_bytes(seed)
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    encode = lambda value: base64.urlsafe_b64encode(value).decode().rstrip('=')
    return key, encode(seed), encode(public)


def test_public_snapshot_signs_digest_and_rejects_wrong_key(tmp_path, monkeypatch):
    publisher = load_publisher(monkeypatch)
    key, seed, public = fixture_key()
    payload = b'public snapshot fixture'

    def snapshot(_router, output, *, inventory):
        inventory.update({i: (1700000000, i == 0) for i in range(18)})
        output.mkdir(parents=True, exist_ok=True)
        (output / 'snapshot.tar.gz').write_bytes(payload)
        return 16

    monkeypatch.setattr(publisher, 'snapshot', snapshot)
    monkeypatch.setattr(publisher.time, 'time', lambda: 1700000000)
    output = tmp_path / 'snapshot'
    assert publisher.publish(tmp_path, output, seed, public) == 16
    manifest = json.loads((output / 'snapshot.tar.gz.json').read_bytes())
    assert manifest['issued'] == 1700000000
    assert manifest['sha256'] == hashlib.sha256(payload).hexdigest()
    info = manifest['inventory']
    assert (info['routers'], info['wss']) == (18, 1)
    key.public_key().verify(base64.urlsafe_b64decode(info['signature'] + '=='),
                            f"I2PHONE-NETDB-INVENTORY-V1\n1700000000\n{manifest['sha256']}\n18\n1\n".encode())
    signature = base64.urlsafe_b64decode(manifest['signature'] + '==')
    key.public_key().verify(signature, f"I2PHONE-NETDB-V1\n{manifest['issued']}\n{manifest['sha256']}\n".encode())
    with pytest.raises(ValueError, match='signer does not match'):
        publisher.publish(tmp_path, tmp_path / 'wrong', seed, 'A' * 43)
    assert not (tmp_path / 'wrong').exists()


def test_public_snapshot_rejects_oversized_archive(tmp_path, monkeypatch):
    publisher = load_publisher(monkeypatch)
    _, seed, public = fixture_key()
    def oversized(_router, output, *, inventory):
        output.mkdir(parents=True, exist_ok=True)
        (output / 'snapshot.tar.gz').write_bytes(b'x' * (4 * 1024 * 1024 + 1))
        return 16
    monkeypatch.setattr(publisher, 'snapshot', oversized)
    with pytest.raises(ValueError, match='download limit'):
        publisher.publish(tmp_path, tmp_path / 'snapshot', seed, public)
    assert not (tmp_path / 'snapshot/snapshot.tar.gz.json').exists()
