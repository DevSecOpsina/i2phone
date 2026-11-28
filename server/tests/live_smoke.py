"""Smoke test a provisioned card over WSS or a local i2pd client tunnel. Dials built-in echo only."""
import argparse
import asyncio
import json
from pathlib import Path
import secrets
import ssl
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from server.cardgen import parse_card
from server.i2phone_server import AUDIO, Tcp, WebSocket, auth_bytes, message


async def probe(card, args):
    from websockets.asyncio.client import connect
    sid = secrets.token_hex(16)
    channels = []
    signing = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(card['client_ed25519_seed_hex']))
    context = ssl.create_default_context(cafile=str(args.ca) if args.ca else None)

    async def lane(i):
        if args.tcp:
            stream = Tcp(*await asyncio.open_connection(*args.tcp.rsplit(':', 1)))
        else:
            ws = await connect(card['forwarder_url'], origin=args.origin, ssl=context,
                               subprotocols=['i2phone.v1.' + card['forwarder_capability']])
            stream = WebSocket(ws)
        channels.append(stream)
        frame = dict(type='AUTH', protocol='I2PHONE/1', operator_extension=card['operator_extension'],
                     session_id=sid, lane_id=i, total_lanes=16, timestamp_ms=time.time_ns()//1000000,
                     nonce_hex=secrets.token_hex(16), client_pubkey_hex=card['client_ed25519_pubkey_hex'])
        frame['signature_hex'] = signing.sign(auth_bytes(frame)).hex()
        await stream.write(message(frame, b''))
        result = json.loads(await stream.read())
        if result.get('type') != 'AUTH_OK' or result.get('server_b32') != card['server_b32'] or result.get('lane_id') != i:
            raise RuntimeError('gateway authentication failed')
        return stream

    async def expect(stream, kind):
        data = await stream.read()
        reply = json.loads(data[1:])
        if data[0] != 1 or reply.get('type') != kind:
            raise RuntimeError(f'Expected {kind}, received {reply.get("type")}: {reply.get("reason","")}')

    try:
        streams = await asyncio.gather(*(lane(i) for i in range(16)))
        print('All 16 lane signatures accepted', flush=True)
        zero = streams[0]
        await zero.write(message(dict(type='REGISTER')))
        await expect(zero, 'REGISTERED')
        print('Operator registered', flush=True)
        await zero.write(message(dict(type='INVITE', call_id=sid, target_number='9196', codec='PCMU',
                                      lanes=16, ptime_ms=20, verified_caller_id=card['default_verified_caller_id'])))
        await expect(zero, 'RINGING')
        await expect(zero, 'ANSWER')
        frames = [AUDIO.pack(2, i, i, i*160, 0) + bytes([i])*160 for i in range(16)]
        # Make each media lane carry data in both directions.
        for channel, frame in zip(streams, frames):
            await channel.write(frame)
            if await channel.read() != frame:
                raise RuntimeError('media mismatch')
        await zero.write(message(dict(type='BYE', call_id=sid)))
        await expect(zero, 'BYE')
        print('16 lanes authenticated, SIP registered, 16/16 echo frames matched, call released')
    finally:
        await asyncio.gather(*(s.close() for s in channels), return_exceptions=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('card', type=Path)
    parser.add_argument('--tcp', help='local i2pd client tunnel IP:port')
    parser.add_argument('--ca', type=Path)
    parser.add_argument('--origin', default='https://gluckdev.github.io')
    parser.add_argument('--timeout', type=float, default=45)
    args = parser.parse_args()
    asyncio.run(asyncio.wait_for(probe(parse_card(args.card.read_text()), args), args.timeout))
