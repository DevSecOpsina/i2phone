"""Run a disposable loopback i2pd for the Yggdrasil browser handshake test."""
import base64
import io
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def string(stream):
    return stream.read(stream.read(1)[0])


def pack_string(value):
    return bytes([len(value)]) + value


def listening(proc, port, log):
    table = Path(f'/proc/{proc.pid}/net/tcp')
    if table.exists():
        return any(row.split()[1:4] == [f'0100007F:{port:04X}', '00000000:0000', '0A']
                   for row in table.read_text().splitlines()[1:])
    return any('Start listening v4 TCP port' in line and str(port) in line
               for line in log.read_text().splitlines())


def signed_mesh_info(directory, address, port):
    """Publish the fixture's alternate interface using its ephemeral signing key."""
    host = ipaddress.IPv6Address(address)
    if host not in ipaddress.IPv6Network('200::/7') or port != 19992:
        raise ValueError('expected the local mesh fixture address and service port')
    raw = (directory / 'router.info').read_bytes()
    identity_size = 387 + int.from_bytes(raw[385:387], 'big')
    if raw[384] != 5 or raw[387:391] != b'\x00\x07\x00\x04':
        raise ValueError('fixture needs an Ed25519/X25519 i2pd router')
    keys = (directory / 'router.keys').read_bytes()
    if keys[:identity_size] != raw[:identity_size] or len(keys) != identity_size + 64:
        raise ValueError('unexpected ephemeral router key format')
    signer = Ed25519PrivateKey.from_private_bytes(keys[-32:])
    signer.public_key().verify(raw[-64:], raw[:-64])
    stream = io.BytesIO(raw[identity_size:-64])
    header = stream.read(9)
    addresses = []
    for _ in range(header[8]):
        prefix = stream.read(9)
        style = string(stream)
        options = io.BytesIO(stream.read(int.from_bytes(stream.read(2), 'big')))
        values = {}
        while options.tell() < len(options.getbuffer()):
            key = string(options)
            if options.read(1) != b'=':
                raise ValueError('invalid RouterAddress')
            values[key] = string(options)
            if options.read(1) != b';':
                raise ValueError('invalid RouterAddress')
        if style == b'NTCP2' and {b'i', b's'} <= values.keys():
            values.update({b'host': str(host).encode(), b'port': str(port).encode()})
            encoded = b''.join(pack_string(k) + b'=' + pack_string(v) + b';' for k, v in sorted(values.items()))
            addresses.append(prefix + pack_string(style) + len(encoded).to_bytes(2, 'big') + encoded)
    if len(addresses) != 1:
        raise ValueError('expected one published NTCP2 listener')
    info = raw[:identity_size] + header[:8] + bytes([len(addresses)]) + b''.join(addresses) + stream.read()
    return info + signer.sign(info)


def run(directory):
    debug = os.environ.get('I2PHONE_YGG_TEST_DEBUG') == '1'
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = reserve.getsockname()[1]
    # The fixture's TCP peer is localhost. i2pd's public-network default
    # rejects that source before processing the first NTCP2 message.
    config = directory / 'i2pd.conf'
    config.write_text('reservedrange=false\nipv4=true\nipv6=false\n')
    args = ['i2pd', f'--datadir={directory}', f'--conf={config}', '--tunconf=/dev/null',
            '--host=127.0.0.1', '--address4=127.0.0.1', '--ipv4',
            # Advertise a transit-capable peer so the production router can
            # select it as a tunnel hop; all interfaces remain loopback-only.
            f'--port={port}', f'--ntcp2.port={port}', '--ntcp2.published=true',
            '--ssu2.enabled=false', '--http.enabled=false', '--httpproxy.enabled=false',
            '--socksproxy.enabled=false', '--sam.enabled=false', '--addressbook.enabled=false',
            '--nettime.enabled=false', '--upnp.enabled=false', '--reseed.threshold=0',
            '--reseed.file=/dev/null', '--log=stdout', '--logclftime',
            '--loglevel=' + ('debug' if debug else 'info')]
    with (directory / 'daemon.log').open('w') as log:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline and proc.poll() is None:
                if (directory / 'router.info').exists():
                    if listening(proc, port, directory / 'daemon.log'):
                        break
                time.sleep(.1)
            else:
                raise RuntimeError('loopback i2pd failed to start: ' + (directory / 'daemon.log').read_text()[-600:])
            print(json.dumps({'port': port}), flush=True)
            request = sys.stdin.readline()
            if request:
                endpoint = json.loads(request)
                info = signed_mesh_info(directory, endpoint['host'], endpoint['port'])
                print(json.dumps({'routerInfo': base64.b64encode(info).decode()}), flush=True)
                sys.stdin.read()  # Driver owns the lifetime of this disposable router.
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if debug:
                print((directory / 'daemon.log').read_text()[-10000:], file=sys.stderr)


if __name__ == '__main__':
    # Ubuntu confines the packaged daemon's writes to this directory.
    parent = None
    if Path('/etc/apparmor.d/usr.bin.i2pd').exists():
        parent = Path.home() / '.i2pd'
        parent.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='i2phone-ygg-ntcp2-', dir=parent) as temp:
        run(Path(temp))
