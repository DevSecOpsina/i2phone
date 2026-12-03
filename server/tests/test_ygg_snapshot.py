import importlib.util
import ipaddress
import struct
from pathlib import Path
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def bootstrap():
    path = Path(__file__).resolve().parents[1] / 'deploy/bootstrap.py'
    spec = importlib.util.spec_from_file_location('bootstrap_ygg_test', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ri(host, port=20000, age=0, key=0, style="NTCP2"):
    signer = Ed25519PrivateKey.from_private_bytes(bytes([key]) * 32)
    identity = bytearray(391)
    identity[352:384] = signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    identity[384:389] = b'\x05\x00\x04\x00\x07'
    def string(value):
        raw = value.encode('ascii')
        return bytes([len(raw)]) + raw
    options = b''.join(string(k) + b'=' + string(v) + b';' for k, v in
                       [('host', host), ('port', str(port)), ('s', 'key'), ('i', 'iv')])
    address = bytes(9) + string(style) + struct.pack('!H', len(options)) + options
    body = bytes(identity) + struct.pack('!QB', int((time.time() - age) * 1000), 1) + address
    return body + signer.sign(body)


def test_signed_ygg_is_opt_in_and_cannot_become_forwarder_target():
    mod = bootstrap()
    public_ygg = str(ipaddress.ip_address('200:1234:5678::1'))
    assert mod.records(ri(public_ygg)) is None
    assert mod.records(ri(public_ygg), include_ygg=True)[1] == [f'[{public_ygg}]:20000']
    assert mod.records(ri('2001:4860:4860::8888'), include_ygg=True) is None
    assert mod.records(ri('200:1234::1', port=27017), include_ygg=True) is None
    assert mod.records(ri('200:1234::1', age=37 * 3600), include_ygg=True) is None
    forged = bytearray(ri(public_ygg)); forged[-1] ^= 1
    from cryptography.exceptions import InvalidSignature
    with pytest.raises(InvalidSignature):
        mod.records(bytes(forged), include_ygg=True)


def test_mixed_archive_does_not_require_sixteen_ygg_peers(tmp_path):
    mod = bootstrap()
    router = tmp_path / 'router/netDb/rA'
    router.mkdir(parents=True)
    for i in range(70):
        host = f'200:1234::{i + 1:x}' if i < 4 else f'8.8.8.{i + 1}'
        (router / f'routerInfo-{i}.dat').write_bytes(ri(host, key=i + 1))
    assert mod.snapshot(tmp_path / 'router', tmp_path / 'output') == 70
    targets = mod.snapshot_targets(tmp_path / 'output/snapshot.tar.gz')
    assert len(targets) == 66
    assert all(not target.startswith('[') for target in targets)


def test_mesh_records_preserve_ipv4_bootstrap_minimum(tmp_path):
    mod = bootstrap()
    netdb = tmp_path / 'router/netDb/rA'
    netdb.mkdir(parents=True)
    output = tmp_path / 'output'
    output.mkdir()
    (output / 'snapshot.tar.gz').write_bytes(b'previous archive')
    for i in range(16):
        host = '200::1' if i == 0 else f'8.8.8.{i}'
        (netdb / f'routerInfo-{i}.dat').write_bytes(ri(host, key=i))
    with pytest.raises(ValueError, match='15/16'):
        mod.snapshot(tmp_path / 'router', output)
    assert (output / 'snapshot.tar.gz').read_bytes() == b'previous archive'


def test_inventory_includes_verified_websocket_only_routers_and_deduplicates():
    mod = bootstrap()
    from cryptography.exceptions import InvalidSignature
    inv = {}
    for style, age in [('wss', 60), ('NTCP2', 120)]:
        mod.records(ri('8.8.8.8', age=age, style=style), inventory=inv)
    mod.records(ri('8.8.8.8', key=1, age=37 * 3600, style='WSS'), inventory=inv)
    forged = bytearray(ri('8.8.8.8', key=2, style='WSS'))
    forged[-1] ^= 1
    with pytest.raises(InvalidSignature):
        mod.records(bytes(forged), inventory=inv)
    assert [wss for _, wss in inv.values()] == [True]
