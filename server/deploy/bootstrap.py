"""Snapshot fresh, signed public NTCP2 RouterInfos from the local i2pd netDb."""
import base64
import hashlib
import io
import ipaddress
from pathlib import Path
import random
import struct
import tarfile
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def records(raw, *, include_ygg=False, inventory=None):
    if len(raw) > 16384 or raw[384:385] != b'\x05' or raw[387:389] != b'\x00\x07':
        return
    size = 387 + int.from_bytes(raw[385:387], 'big')
    identity = raw[:size]
    Ed25519PublicKey.from_public_bytes(raw[352:384]).verify(raw[-64:], raw[:-64])
    stream = io.BytesIO(raw[size:-64])
    published, count = struct.unpack('!QB', stream.read(9))
    if not -300 <= time.time() - published / 1000 < 36 * 3600:
        return

    def string(source):
        length = source.read(1)[0]
        return source.read(length).decode("ascii")

    endpoints = []
    has_wss = False
    for _ in range(count):
        stream.read(9)
        style = string(stream)
        length, = struct.unpack('!H', stream.read(2))
        encoded = stream.read(length)
        if len(encoded) != length:
            raise ValueError('truncated RouterAddress')
        has_wss |= style.upper() == 'WSS'
        options = io.BytesIO(encoded)
        if style != 'NTCP2':
            continue
        params = {}
        while options.tell() < len(options.getbuffer()):
            key = string(options)
            if options.read(1) != b'=':
                raise ValueError('malformed RouterAddress')
            params[key] = string(options)
            if options.read(1) != b';':
                raise ValueError('malformed RouterAddress')
        if {'host','port','s','i'} <= params.keys():
            host, port = ipaddress.ip_address(params['host']), int(params['port'])
            if host.version == 4 and host.is_global and 16384 <= port <= 65535 and port not in {27017,31000,32000}:
                endpoints.append(f'{host}:{port}')
            elif include_ygg and host.version == 6 and host in ipaddress.ip_network('200::/7') and 16384 <= port <= 65535 and port not in {27017,31000,32000}:
                endpoints.append(f'[{host}]:{port}')
    key = base64.b64encode(hashlib.sha256(identity).digest(), altchars=b'-~').decode()
    if inventory is not None and (key not in inventory or published > inventory[key][0]):
        inventory[key] = (published, has_wss)
    if endpoints:
        return key, endpoints


def snapshot(router, output, *, inventory=None):
    data = {}
    candidates = list((router / 'netDb').glob('r*/routerInfo-*.dat'))
    random.SystemRandom().shuffle(candidates)
    for path in [router / 'router.info', *candidates]:
        try:
            raw = path.read_bytes()
            found = records(raw, include_ygg=True, inventory=inventory)
            if found and (len(data) < 2048 or found[0] in data):
                data[found[0]] = raw, found[1]
        except (OSError, IndexError, ValueError, InvalidSignature, struct.error):
            continue
        if inventory is None and len(data) >= 2048:
            break
    # This archive also feeds IPv4 clients and the forwarder's allowlist.
    ipv4_routers = sum(any(not address.startswith('[') for address in endpoints)
                       for _, endpoints in data.values())
    if ipv4_routers < 16:
        raise ValueError(f'waiting for public IPv4 NTCP2 RouterInfos ({ipv4_routers}/16)')
    output.mkdir(parents=True, exist_ok=True)
    tmp = output / 'snapshot.tmp'
    with tarfile.open(tmp, 'w:gz', format=tarfile.USTAR_FORMAT) as tar:
        for key, (raw, _) in data.items():
            entry = tarfile.TarInfo(f'r{key[0]}/routerInfo-{key}.dat')
            entry.size = len(raw)
            tar.addfile(entry, io.BytesIO(raw))
    tmp.replace(output / 'snapshot.tar.gz')
    return len(data)


def snapshot_targets(archive):
    """Return the exact public peer endpoints a cold client can authenticate."""
    peers = {}
    with tarfile.open(archive, 'r:gz') as tar:
        for entry in tar:
            if not entry.isfile() or not 0 < entry.size <= 16384:
                continue
            try:
                peer = records(tar.extractfile(entry).read())
            except (IndexError, ValueError, InvalidSignature, struct.error):
                continue
            if peer:
                peers[peer[0]] = peer[1]
    if len(peers) < 16:
        raise ValueError('snapshot has fewer than 16 fresh signed NTCP2 peers')
    return sorted({address for endpoints in peers.values() for address in endpoints})


if __name__ == "__main__":
    import sys
    print(snapshot(Path(sys.argv[1]), Path(sys.argv[2])), 'signed public RouterInfos')
