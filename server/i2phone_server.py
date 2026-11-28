"""I2PHONE/1 authenticated TCP and binary WebSocket voice gateway."""
import argparse
import asyncio
from contextlib import suppress
import json
import math
from pathlib import Path
import re
import struct
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if __package__:
    from .cardgen import number
    from .sip_bridge import SIP
else:
    from cardgen import number
    from sip_bridge import SIP

LANES, MAX_FRAME = 16, 16 * 1024
AUDIO = struct.Struct("!BBIIB")


def pack(body):
    return len(body).to_bytes(4, "big") + body


def message(data, kind=b"\x01"):
    return kind + json.dumps(data, separators=(",", ":")).encode()


def auth_bytes(auth):
    return "|".join(str(auth[k]) for k in ("protocol", "session_id", "lane_id", "operator_extension",
                                          "timestamp_ms", "nonce_hex")).encode("ascii")


class Reorder:
    """Release consecutive frames immediately. Age out a hole after 150 ms."""
    def __init__(self, deliver):
        self.deliver = deliver
        self.expected = 0
        self.frames = {}
        self.timer = None
        self.loop = asyncio.get_running_loop()

    def push(self, seq, *frame):
        # Unwrap around the next sequence, rejecting duplicates and stale packets.
        distance = (seq - self.expected) & 0xffffffff
        if distance >= 0x80000000 or self.expected + distance in self.frames:
            return
        if len(self.frames) >= 128:
            self.expire()
        self.frames[self.expected + distance] = (self.loop.time(), (seq, *frame))
        self.drain()

    def drain(self):
        if self.timer:
            self.timer.cancel()
            self.timer = None
        while self.expected in self.frames:
            _, args = self.frames.pop(self.expected)
            self.expected += 1
            self.deliver(*args)
        if self.frames:
            first_seen = min(entry[0] for entry in self.frames.values())
            self.timer = self.loop.call_at(first_seen + 0.150, self.expire)

    def expire(self):
        if self.frames:
            self.expected = min(self.frames)
            self.drain()

    def close(self):
        if self.timer:
            self.timer.cancel()
        self.frames.clear()


class Tcp:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer

    async def read(self):
        n = int.from_bytes(await self.reader.readexactly(4), "big")
        if not 0 < n <= MAX_FRAME:
            raise ValueError("invalid frame size")
        return await self.reader.readexactly(n)

    async def write(self, data):
        self.writer.write(pack(data))
        await self.writer.drain()

    async def close(self):
        self.writer.close()
        with suppress(OSError):
            await self.writer.wait_closed()


class WebSocket:
    def __init__(self, socket):
        self.socket = socket
        self.buffer = bytearray()

    async def read(self):
        while True:
            if len(self.buffer) >= 4:
                count = int.from_bytes(self.buffer[:4], "big")
                if not 0 < count <= MAX_FRAME:
                    raise ValueError("invalid frame size")
                if len(self.buffer) >= 4 + count:
                    body = bytes(self.buffer[4:4 + count])
                    del self.buffer[:4 + count]
                    return body
            data = await self.socket.recv()
            if not isinstance(data, bytes):
                raise ValueError("binary WebSocket required")
            self.buffer.extend(data)

    async def write(self, data):
        await self.socket.send(pack(data))

    async def close(self):
        await self.socket.close()


class Lane:
    def __init__(self, transport):
        self.transport = transport
        self.queue = asyncio.Queue(128)

    def put(self, data):
        try:
            self.queue.put_nowait(data)
        except asyncio.QueueFull:
            self.stop()

    async def send(self):
        while True:
            data = await self.queue.get()
            if data is None:
                return
            await asyncio.wait_for(self.transport.write(data), 10)

    def stop(self):
        if self.queue.full():
            self.queue.get_nowait()
        self.queue.put_nowait(None)


def tone_payload(codec, seq):
    # Standard G.711 companding for a 440 Hz, -15 dBFS test signal.
    output = bytearray()
    for sample in range(seq * 160, (seq + 1) * 160):
        value = round(5800 * math.sin(2 * math.pi * 440 * (sample % 200) / 8000))
        if codec == 0:
            biased = min(abs(value), 32635) + 132
            exponent = max(0, biased.bit_length() - 8)
            code = ((value < 0) << 7) | (exponent << 4) | ((biased >> (exponent + 3)) & 15)
            output.append(code ^ 255)
        else:
            magnitude = value if value >= 0 else -value - 1
            exponent = max(0, magnitude.bit_length() - 8)
            mantissa = magnitude >> (exponent + 3 if exponent else 4)
            output.append(((exponent << 4) | (mantissa & 15)) ^ (0xd5 if value >= 0 else 0x55))
    return bytes(output)


class Call:
    def __init__(self, owner, cid, target, codec, peer):
        self.owner, self.cid, self.target, self.codec, self.peer = owner, cid, target, codec, peer
        self.answered = False
        self.buffers = {}
        self.task = None

    def start_media(self):
        self.answered = True
        for member in (self.owner, self.peer):
            if member:
                self.buffers[member] = Reorder(lambda *args, m=member: self.route(m, *args))

    def route(self, source, seq, timestamp, codec, payload):
        if self.peer:
            (self.peer if source is self.owner else self.owner).audio(seq, timestamp, codec, payload)
        elif self.target == "9196":
            source.audio(seq, timestamp, codec, payload)
        elif source.sip and source.sip.media:
            source.sip.media.send(seq, timestamp, payload)

    async def tone(self):
        loop = asyncio.get_running_loop()
        start = loop.time()
        seq = 0
        cycle = [tone_payload(self.codec, i) for i in range(5)]
        while True:
            self.owner.audio(seq, seq * 160, self.codec, cycle[seq % 5])
            seq += 1
            await asyncio.sleep(max(0, start + seq * .020 - loop.time()))

    def end(self, reason="hangup"):
        if self.task and self.task is not asyncio.current_task():
            self.task.cancel()
        for buffer in self.buffers.values():
            buffer.close()
        for member in (self.owner, self.peer):
            if member and member.call is self:
                member.call = None
                member.control("BYE", call_id=self.cid, reason=reason)


class Session:
    def __init__(self, gateway, identity, extension, record):
        self.gateway, self.identity, self.ext, self.record = gateway, identity, extension, record
        self.lanes = {}
        self.registered = False
        self.sip = self.call = None
        self.closed = False
        self.deadline = asyncio.get_running_loop().call_later(90, self.abort_unregistered)

    def abort_unregistered(self):
        if not self.registered:
            for lane in self.lanes.values():
                lane.stop()

    def control(self, kind, **fields):
        if 0 in self.lanes:
            self.lanes[0].put(message(dict(type=kind, **fields)))

    def audio(self, seq, timestamp, codec, payload):
        if self.lanes:
            ids = sorted(self.lanes)
            lane = ids[seq % len(ids)]
            self.lanes[lane].put(AUDIO.pack(2, lane, seq & 0xffffffff, timestamp & 0xffffffff, codec) + payload)

    async def register(self):
        if len(self.lanes) != LANES:
            raise ValueError("REGISTER requires 16 authenticated lanes")
        if self.registered:
            self.control("REGISTERED", operator_extension=self.ext, lanes=LANES)
            return
        if self.ext in self.gateway.operators:
            raise ValueError("operator already registered")
        self.gateway.operators[self.ext] = self
        try:
            if self.gateway.sip_peer:
                self.sip = SIP(self.gateway.sip_peer, self.gateway.sip_domain,
                               self.record.get("sip_user", self.ext), self.record["sip_password"],
                               lambda: self.call and self.call.end("FreeSWITCH hung up"), self.audio)
                await self.sip.register()
            self.registered = True
            self.deadline.cancel()
            self.control("REGISTERED", operator_extension=self.ext, lanes=LANES)
        except BaseException:
            self.gateway.operators.pop(self.ext, None)
            if self.sip:
                await self.sip.close()
                self.sip = None
            raise

    async def external(self, call, caller):
        try:
            await self.sip.invite(call.target, caller, call.codec,
                                  lambda: self.control("RINGING", call_id=call.cid))
            if self.call is call:
                call.start_media()
                self.control("ANSWER", call_id=call.cid)
        except (ValueError, OSError, KeyError, asyncio.TimeoutError) as exc:
            if self.call is call:
                self.control("ERROR", call_id=call.cid, reason=str(exc))
                call.end("FreeSWITCH call failed")
            if self.sip and self.sip.dialog and self.sip.dialog.get("answered"):
                await self.sip.hangup()
        finally:
            if self.sip and self.sip.dialog and not self.sip.dialog.get("answered"):
                self.sip.release()

    async def handle(self, msg):
        kind = msg["type"]
        if kind == "PING":
            self.control("PONG", **{k: v for k, v in msg.items() if k != "type"})
        elif kind == "PONG":
            return
        elif kind == "REGISTER":
            await self.register()
        elif not self.registered:
            raise ValueError("REGISTER required")
        elif kind == "INVITE":
            if self.call or (self.sip and self.sip.dialog):
                raise ValueError("operator busy")
            target, caller, cid = number(msg["target_number"]), number(msg["verified_caller_id"]), msg["call_id"]
            if not isinstance(cid, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", cid):
                raise ValueError("invalid call_id")
            if msg.get("ptime_ms", 20) != 20 or msg.get("lanes", 16) != LANES:
                raise ValueError("unsupported media parameters")
            codec = ("PCMU", "PCMA").index(msg.get("codec", "PCMU"))
            peer = self.gateway.operators.get(target)
            if peer and (peer is self or peer.call or not peer.registered):
                raise ValueError("operator busy")
            if not peer and target not in ("9196", "9197") and not self.sip:
                raise ValueError("target unavailable")
            call = self.call = Call(self, cid, target, codec, peer)
            if peer:
                peer.call = call
                peer.control("INVITE", **{k: v for k, v in msg.items() if k not in ("type", "from_extension")},
                             from_extension=self.ext)
                self.control("RINGING", call_id=cid)
            elif target in ("9196", "9197"):
                self.control("RINGING", call_id=cid)
                call.start_media()
                self.control("ANSWER", call_id=cid)
                if target == "9197":
                    call.task = asyncio.create_task(call.tone())
            else:
                # A pending SIP INVITE must receive its final response even after CANCEL.
                asyncio.create_task(self.external(call, caller))
        else:
            call = self.call
            if not call or msg.get("call_id") != call.cid:
                raise ValueError("unknown call")
            if kind in ("RINGING", "ANSWER") and call.peer is self and not call.answered:
                if kind == "ANSWER":
                    call.start_media()
                call.owner.control(kind, call_id=call.cid)
            elif kind == "DTMF" and call.answered:
                digit = msg.get("digit")
                if not isinstance(digit, str) or not re.fullmatch(r"[0-9A-D*#]", digit):
                    raise ValueError("invalid DTMF digit")
                other = call.peer if self is call.owner else call.owner
                if other:
                    other.control("DTMF", call_id=call.cid, digit=digit)
                elif self.sip and self.sip.dialog:
                    await self.sip.dtmf(digit)
            elif kind == "BYE":
                call.end()
                if self.sip:
                    await self.sip.hangup()
            else:
                raise ValueError("unexpected call control")

    async def close(self):
        if self.closed:
            return
        self.closed = True
        self.deadline.cancel()
        if self.call:
            self.call.end("operator disconnected")
        if self.gateway.operators.get(self.ext) is self:
            del self.gateway.operators[self.ext]
        self.gateway.sessions.pop(self.identity, None)
        for lane in self.lanes.values():
            lane.stop()
        if self.sip:
            await self.sip.close()


class Gateway:
    def __init__(self, registry, server_b32, sip_peer=None, sip_domain=None):
        self.registry, self.b32, self.sip_peer, self.sip_domain = registry, server_b32, sip_peer, sip_domain
        self.nonces, self.sessions, self.operators = {}, {}, {}
        self.last_prune = 0

    def authenticate(self, auth, lane):
        now = time.time_ns() // 1000000
        sid, index, ext = auth["session_id"], auth["lane_id"], auth["operator_extension"]
        if (auth.get("type") != "AUTH" or auth.get("protocol") != "I2PHONE/1"
                or type(index) is not int or not 0 <= index < LANES or auth["total_lanes"] != LANES
                or not re.fullmatch("[0-9a-f]{32}", sid) or not re.fullmatch("[0-9]{1,16}", ext)
                or not re.fullmatch("[0-9a-f]{32}", auth["nonce_hex"])
                or type(auth["timestamp_ms"]) is not int or abs(now - auth["timestamp_ms"]) > 60000):
            raise ValueError("invalid handshake")
        record = json.loads(self.registry.read_text())[ext]
        if record["client_pubkey_hex"] != auth["client_pubkey_hex"]:
            raise ValueError("unknown key")
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(record["client_pubkey_hex"]))
        key.verify(bytes.fromhex(auth["signature_hex"]), auth_bytes(auth))
        if now - self.last_prune >= 1000:
            self.nonces = {k: expiry for k, expiry in self.nonces.items() if expiry >= now}
            self.last_prune = now
        nonce = (ext, auth["nonce_hex"])
        if nonce in self.nonces:
            raise ValueError("replayed authentication")
        self.nonces[nonce] = auth["timestamp_ms"] + 60000
        session = self.sessions.get(sid)
        if session is None:
            session = self.sessions[sid] = Session(self, sid, ext, record)
        if session.ext != ext or index in session.lanes or session.record != record:
            raise ValueError("lane or session already in use")
        session.lanes[index] = lane
        return session, index

    async def run(self, transport):
        lane = Lane(transport)
        session = None
        tasks = []
        try:
            first = await asyncio.wait_for(transport.read(), 30)
            prefix = b"\x01" if first.startswith(b"\x01") else b""
            try:
                session, index = self.authenticate(json.loads(first[len(prefix):]), lane)
            except (InvalidSignature, KeyError, TypeError, ValueError):
                await transport.write(message(dict(type="ERROR", reason="authentication failed"), prefix))
                return
            await transport.write(message(dict(type="AUTH_OK", session_id=session.identity,
                                               lane_id=index, server_b32=self.b32), prefix))

            async def consume():
                while True:
                    body = await transport.read()
                    if body[0] == 1 and index == 0:
                        try:
                            msg = json.loads(body[1:])
                            if not isinstance(msg, dict):
                                raise ValueError("control must be an object")
                            await session.handle(msg)
                        except (ValueError, TypeError, KeyError, asyncio.TimeoutError, OSError) as exc:
                            session.control("ERROR", reason=str(exc))
                    elif body[0] == 2 and len(body) == AUDIO.size + 160:
                        _, stripe, seq, stamp, codec = AUDIO.unpack_from(body)
                        if stripe != index or codec not in (0, 1):
                            raise ValueError("invalid audio lane or codec")
                        call = session.call
                        if call and call.answered and call.codec == codec:
                            call.buffers[session].push(seq, stamp, codec, body[AUDIO.size:])
                    else:
                        raise ValueError("unexpected frame on lane")
            tasks = [asyncio.create_task(consume()), asyncio.create_task(lane.send())]
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except (asyncio.TimeoutError, OSError, ValueError, asyncio.IncompleteReadError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            if session:
                session.lanes.pop(index, None)
                if index == 0 or not session.lanes:
                    await session.close()
            await transport.close()

    async def tcp(self, reader, writer):
        await self.run(Tcp(reader, writer))

    async def ws(self, socket):
        from websockets.exceptions import ConnectionClosed
        with suppress(ConnectionClosed):
            await self.run(WebSocket(socket))


async def main():
    from websockets.asyncio.server import serve
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=15060)
    parser.add_argument("--ws-port", type=int, default=15061)
    parser.add_argument("--authorized-cards", type=Path, default=Path("/etc/i2phone/authorized-cards.json"))
    parser.add_argument("--server-b32", required=True)
    parser.add_argument("--sip-host")
    parser.add_argument("--sip-port", type=int, default=5060)
    parser.add_argument("--sip-domain")
    args = parser.parse_args()
    if not re.fullmatch("[a-z2-7]{52}\\.b32\\.i2p", args.server_b32):
        parser.error("invalid --server-b32")
    gateway = Gateway(args.authorized_cards, args.server_b32,
                      (args.sip_host, args.sip_port) if args.sip_host else None,
                      args.sip_domain or args.sip_host)
    async with await asyncio.start_server(gateway.tcp, args.bind, args.port) as tcp:
        async with serve(gateway.ws, args.bind, args.ws_port, compression=None, max_size=65536):
            await tcp.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
