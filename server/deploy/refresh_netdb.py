"""Publish a fresh signed netDb digest and the NTCP2 peers from the same archive."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bootstrap import snapshot, snapshot_targets


def atomic_file(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def signed_manifest(signer, digest, issued):
    signature = signer.sign(f'I2PHONE-NETDB-V1\n{issued}\n{digest}\n'.encode())
    return json.dumps(dict(sha256=digest, issued=issued,
                           signature=base64.urlsafe_b64encode(signature).decode().rstrip('='))).encode()


def signed_digest(keys, digest, issued):
    public_len = 387 + int.from_bytes(keys[385:387], 'big')
    if (keys[384] != 5 or keys[387:389] != b'\x00\x07'
            or len(keys) not in (public_len + 32 + 32, public_len + 256 + 32)):
        raise ValueError('expected an online Ed25519 I2P server destination')
    signer = Ed25519PrivateKey.from_private_bytes(keys[-32:])
    if signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw) != keys[352:384]:
        raise ValueError('I2P destination signing key mismatch')
    return signed_manifest(signer, digest, issued)


def refresh(router, public, targets):
    public.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=public) as work:
        temp = Path(work)
        count = snapshot(router, temp)
        archive = temp / 'snapshot.tar.gz'
        peers = snapshot_targets(archive)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        manifest = signed_digest((router / 'i2phone-destination.dat').read_bytes(),
                                 digest, int(time.time()))
        atomic_file(targets, ('\n'.join(peers) + '\n').encode(), 0o644)
        archive.chmod(0o644)
        archive.replace(public / 'snapshot.tar.gz')
        atomic_file(public / 'snapshot.tar.gz.json', manifest, 0o644)
        return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--router', type=Path, default=Path('/opt/i2phone/router'))
    parser.add_argument('--public', type=Path, default=Path('/opt/i2phone/public'))
    parser.add_argument('--targets', type=Path, default=Path('/etc/i2phone/ntcp2-targets'))
    args = parser.parse_args()
    if Path("/etc/i2phone/receive-only").is_file():
        parser.exit(message="Public bootstrap is disabled on this receive-only host.\n")
    print(refresh(args.router, args.public, args.targets), 'signed peers published')
