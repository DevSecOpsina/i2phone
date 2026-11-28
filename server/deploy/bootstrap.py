"""Snapshot fresh, signed public NTCP2 RouterInfos from the local i2pd netDb."""
import base64
import hashlib
import io
import ipaddress
from pathlib import Path
import struct
import tarfile
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def records(raw):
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
    for _ in range(count):
        stream.read(9)
        style = string(stream)
        options = io.BytesIO(stream.read(int.from_bytes(stream.read(2), 'big')))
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
    if endpoints:
        key = base64.b64encode(hashlib.sha256(identity).digest(), altchars=b'-~').decode()
        return key, endpoints


def snapshot(router, output):
    data = {}
    for path in [router / 'router.info', *sorted((router / 'netDb').glob('r*/routerInfo-*.dat'))]:
        try:
            raw = path.read_bytes()
            found = records(raw)
            if found:
                data[found[0]] = raw, found[1]
        except (OSError, IndexError, ValueError, InvalidSignature, struct.error):
            continue
        if len(data) >= 256:
            break
    if len(data) < 16:
        raise ValueError(f'waiting for public NTCP2 RouterInfos ({len(data)}/16)')
    output.mkdir(parents=True, exist_ok=True)
    tmp = output / 'snapshot.tmp'
    with tarfile.open(tmp, 'w:gz', format=tarfile.USTAR_FORMAT) as tar:
        for key, (raw, _) in data.items():
            entry = tarfile.TarInfo(f'r{key[0]}/routerInfo-{key}.dat')
            entry.size = len(raw)
            tar.addfile(entry, io.BytesIO(raw))
    tmp.replace(output / 'snapshot.tar.gz')
    return len(data)


if __name__ == "__main__":
    import sys
    print(snapshot(Path(sys.argv[1]), Path(sys.argv[2])), 'signed public RouterInfos')
