"""Prepare the raw browser router's signed snapshot from an independent i2pd netDb."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from bootstrap import snapshot
from refresh_netdb import signed_manifest


def publish(router, output, seed, expected_public_key):
    signer = Ed25519PrivateKey.from_private_bytes(base64.b64decode(seed + '=', altchars=b'-_', validate=True))
    public_key = signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if base64.urlsafe_b64encode(public_key).decode().rstrip('=') != expected_public_key:
        raise ValueError('snapshot signer does not match the public bootstrap configuration')
    count = snapshot(router, output)
    archive = output / 'snapshot.tar.gz'
    if archive.stat().st_size > 4 * 1024 * 1024:
        raise ValueError('snapshot exceeds the browser router download limit')
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    manifest = signed_manifest(signer, digest, int(time.time()))
    (output / 'snapshot.tar.gz.json').write_bytes(manifest)
    return count


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('router', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    config = json.loads(os.environ['I2PHONE_PUBLIC_BOOTSTRAP_JSON'])
    count = publish(args.router, args.output, os.environ['I2PHONE_SNAPSHOT_SIGNING_SEED'],
                    config['snapshot_signing_key'])
    print(f'Signed a snapshot of {count} public NTCP2 routers')
