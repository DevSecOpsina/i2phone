import asyncio
import json
import random
import re
import secrets
import socket
import statistics
import struct
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from server import cardgen
from server.i2phone_server import AUDIO, Gateway, Lane, Reorder, Tcp, auth_bytes, message, pack
from server.sip_bridge import SIP, parse_sdp_audio, verified_header
from server.tests.card_fixtures import B32, DEST, credential


def test_cards(tmp_path):
    assert cardgen.server_b32(DEST) == B32
    card = credential("1001")
    path, reg = tmp_path / "usercard.txt", tmp_path / "authorized-cards.json"
    cardgen.provision(reg, path, card, pin="secret-pin")
    assert cardgen.provision(reg, path, credential("1001"), pin="secret-pin") == card
    refreshed = cardgen.generate(
        "1001", DEST, "wss://203-0-113-10.sslip.io/stream", "B" * 43,
        "https://203-0-113-10.sslip.io/snapshot.tar.gz", "1" * 64,
    )
    updated = cardgen.provision(reg, path, refreshed, pin="secret-pin")
    assert updated["client_ed25519_seed_hex"] == card["client_ed25519_seed_hex"]
    assert updated["sip_password"] == card["sip_password"]
    assert updated["forwarder_url"] == "wss://203-0-113-10.sslip.io/stream"
    assert updated["snapshot_url"] == "https://203-0-113-10.sslip.io/snapshot.tar.gz"
    raw_v2 = path.read_text()
    assert raw_v2.splitlines() == [raw_v2.strip()]
    assert "I2CARD2-" in raw_v2
    assert "203-0-113-10.sslip.io" not in raw_v2
    assert B32 not in raw_v2
    assert card["sip_password"] not in raw_v2
    assert cardgen.card_requires_pin(raw_v2) is True
    with pytest.raises(ValueError):
        cardgen.parse_card(raw_v2, pin="wrong-pin")
    assert cardgen.parse_card(raw_v2, pin="secret-pin") == updated
    assert cardgen.decode_code(cardgen.encode_code(card)) == card
    sealed_v2 = cardgen.card_text(updated, sealed=True)
    assert cardgen.card_requires_pin(sealed_v2) is False
    assert cardgen.parse_card(sealed_v2) == updated
    assert "client_ed25519_seed_hex" not in reg.read_text()
    assert path.stat().st_mode & 0o077 == 0
    with pytest.raises(ValueError):
        cardgen.decode_code(cardgen.encode_code(dict(card, server_b32="x.b32.i2p")))
    with pytest.raises(ValueError):
        cardgen.parse_card(sealed_v2 + "forwarder_url = wss://leak.invalid/stream\n")
    assert verified_header("+49309998877") == "X-Verified-Caller-ID: +49309998877"
    with pytest.raises(ValueError):
        verified_header("123\r\nX-Bad: 1")


def auth(card, sid, lane, resume_token=None):
    data = dict(type="AUTH", protocol="I2PHONE/1", session_id=sid, lane_id=lane, total_lanes=16,
                operator_extension=card["operator_extension"], client_pubkey_hex=card["client_ed25519_pubkey_hex"],
                timestamp_ms=time.time_ns() // 1000000, nonce_hex=secrets.token_hex(16))
    if resume_token is not None:
        data["resume_token"] = resume_token
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(card["client_ed25519_seed_hex"]))
    data["signature_hex"] = key.sign(auth_bytes(data)).hex()
    return data


async def connect(address, card, *, resume=None, control_address=None, call_control=False):
    sid = secrets.token_hex(16)

    async def lane(index):
        stream = Tcp(*await asyncio.open_connection(*(control_address if index == 0 and control_address else address)))
        await stream.write(message(auth(card, sid, index), b""))
        assert json.loads(await stream.read()) == dict(type="AUTH_OK", server_b32=B32, session_id=sid, lane_id=index)
        return stream
    streams = await asyncio.gather(*(lane(i) for i in range(16)))
    options = {"control_resume_v1": True} if resume is not None else {}
    if call_control:
        options["call_control_v1"] = True
    await streams[0].write(message(dict(type="REGISTER", **options)))
    reply = await control(streams)
    assert reply["type"] == "REGISTERED"
    assert (reply.get("call_control_v1") is True) == (call_control and resume is not None)
    if resume is not None:
        resume.update(sid=sid, token=reply["control_resume_v1"])
    return streams


async def control(streams):
    frame = await asyncio.wait_for(streams[0].read(), 3)
    assert frame[0] == 1
    return json.loads(frame[1:])


def setup_gateway(tmp_path, **options):
    cards = [credential(ext) for ext in ("1001", "1002")]
    reg = tmp_path / "authorized-cards.json"
    for card in cards:
        cardgen.provision(reg, tmp_path / card["card_id"], card)
    return Gateway(reg, B32, **options), cards


def invite(target, **changes):
    return dict(dict(type="INVITE", call_id="test-call", target_number=target,
                     verified_caller_id="+49309998877", codec="PCMU", ptime_ms=20, lanes=16), **changes)


def test_authentication_and_websocket(tmp_path):
    async def run():
        from websockets.asyncio.client import connect as ws_connect
        from websockets.asyncio.server import serve
        gateway, cards = setup_gateway(tmp_path)
        async with serve(gateway.ws, "127.0.0.1", 0) as server:
            port = server.sockets[0].getsockname()[1]
            async with ws_connect(f"ws://127.0.0.1:{port}/stream") as ws:
                sid = secrets.token_hex(16)
                data = auth(cards[0], sid, 2)
                wire = pack(message(data))
                await ws.send(wire[:3])
                await ws.send(wire[3:])
                assert json.loads((await ws.recv())[5:])["type"] == "AUTH_OK"
                for invalid in (data, dict(auth(cards[0], sid, 0), signature_hex="00" * 64),
                                auth(cards[1], sid, 1), auth(cards[0], sid, 2)):
                    async with ws_connect(f"ws://127.0.0.1:{port}/stream") as rejected:
                        await rejected.send(pack(message(invalid)))
                        assert json.loads((await rejected.recv())[5:])["type"] == "ERROR"
    asyncio.run(run())


def test_echo_tone_and_loss(tmp_path):
    async def run():
        gateway, cards = setup_gateway(tmp_path)
        async with await asyncio.start_server(gateway.tcp, "127.0.0.1", 0) as listener:
            client = await connect(listener.sockets[0].getsockname(), cards[0])
            zero = client[0]
            try:
                await zero.write(message(invite("9196", verified_caller_id="1\nInjected")))
                assert (await control(client))["type"] == "ERROR"
                await zero.write(message(invite("9196")))
                assert [(await control(client))["type"] for _ in range(2)] == ["RINGING", "ANSWER"]
                frame = AUDIO.pack(2, 3, 3, 480, 0) + b"x" * 160
                start = asyncio.get_running_loop().time()
                await client[3].write(frame)
                assert await asyncio.wait_for(client[3].read(), 1) == frame
                # The hole before sequence 3 is awaited for the whole WAN jitter window.
                assert asyncio.get_running_loop().time() - start >= .44
                await zero.write(message(dict(type="BYE", call_id="test-call")))
                assert (await control(client))["type"] == "BYE"
                await zero.write(message(invite("9197", codec="PCMA")))
                assert [(await control(client))["type"] for _ in range(2)] == ["RINGING", "ANSWER"]
                tone = await client[0].read()
                assert AUDIO.unpack_from(tone) == (2, 0, 0, 0, 1)
                assert len(set(tone[AUDIO.size:])) > 20
            finally:
                await asyncio.gather(*(lane.close() for lane in client))
    asyncio.run(run())


def test_bidirectional_2400_frames(tmp_path):
    async def run():
        gateway, cards = setup_gateway(tmp_path)
        loop = asyncio.get_running_loop()
        count = 2400
        async with await asyncio.start_server(gateway.tcp, "127.0.0.1", 0) as listener:
            address = listener.sockets[0].getsockname()
            a, b = await asyncio.gather(*(connect(address, card) for card in cards))
            try:
                await a[0].write(message(invite("1002")))
                incoming = await control(b)
                assert incoming["verified_caller_id"] == "+49309998877"
                assert incoming["from_extension"] == "1001"
                assert (await control(a))["type"] == "RINGING"
                await b[0].write(message(dict(type="ANSWER", call_id="test-call")))
                assert (await control(a))["type"] == "ANSWER"
                await a[0].write(message(dict(type="DTMF", call_id="test-call", digit="#")))
                assert (await control(b))["digit"] == "#"
                start = loop.time() + .1

                async def source(streams, marker):
                    rng = random.Random(marker)
                    events = sorted((start + i * .020 + rng.uniform(0, .066), i) for i in range(count))
                    assert any(a[1] > b[1] for a, b in zip(events, events[1:]))
                    for at, seq in events:
                        await asyncio.sleep(max(0, at - loop.time()))
                        index = seq % 16
                        payload = struct.pack("!II", marker, seq) + b"\xff" * 152
                        await streams[index].write(AUDIO.pack(2, index, seq, seq * 160, 0) + payload)

                async def sink(streams, marker):
                    received, delays = [], []
                    def deliver(seq, stamp, payload):
                        received.append(seq)
                        assert stamp == seq * 160 and struct.unpack_from("!II", payload) == (marker, seq)
                        assert len(payload) == 160 and payload[8:] == b"\xff" * 152
                        delays.append((loop.time() - (start + seq * .020)) * 1000)
                    reorder = Reorder(deliver)
                    async def receive(index, lane):
                        for _ in range(index, count, 16):
                            frame = await lane.read()
                            kind, stripe, seq, stamp, codec = AUDIO.unpack_from(frame)
                            assert (kind, stripe, codec) == (2, index, 0)
                            reorder.push(seq, stamp, frame[AUDIO.size:])
                    try:
                        await asyncio.gather(*(receive(i, s) for i, s in enumerate(streams)))
                        assert received == list(range(count))
                    finally:
                        reorder.close()
                    return statistics.quantiles(delays, n=100)[94]
                _, _, p95a, p95b = await asyncio.wait_for(asyncio.gather(
                    source(a, 1001), source(b, 1002), sink(b, 1001), sink(a, 1002)), 60)
                print(f"16 lanes, 2400/2400 each direction, p95 {p95a:.1f} ms / {p95b:.1f} ms")
                await a[0].write(message(dict(type="BYE", call_id="test-call")))
                assert (await control(b))["type"] == "BYE"
            finally:
                await asyncio.gather(*(lane.close() for lane in a + b))
    asyncio.run(run())


def test_sip_register_invite_rtp_info_bye():
    """Exercise SIP over a TCP socket and both RTP directions over real UDP sockets."""
    async def run():
        import socket
        loop = asyncio.get_running_loop()
        rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        rtp.bind(("127.0.0.1", 0))
        rtp.setblocking(False)
        observed, received = [], asyncio.Queue()
        finished = loop.create_future()

        async def peer(reader, writer):
            try:
                while True:
                    text = (await reader.readuntil(b"\r\n\r\n")).decode()
                    lines = text.rstrip().split("\r\n")
                    method = lines[0].split()[0]
                    h = dict(line.split(": ", 1) for line in lines[1:])
                    await reader.readexactly(int(h["Content-Length"]))
                    if method == "ACK":
                        continue
                    observed.append((method, h))
                    status, extra, content = "200 OK", [], b""
                    if method in ("REGISTER", "INVITE") and "Authorization" not in h:
                        status = "401 Unauthorized"
                        extra = ['WWW-Authenticate: Digest realm="pbx", nonce="xyz", algorithm=MD5, qop="auth"']
                    elif method == "INVITE":
                        assert h["X-Verified-Caller-ID"] == "+49309998877"
                        extra = ["Contact: <sip:echo@127.0.0.1>", "Content-Type: application/sdp"]
                        content = (f"v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio {rtp.getsockname()[1]} RTP/AVP 8\r\n").encode()
                    elif method == "INFO":
                        assert h["Content-Type"] == "application/dtmf-relay"
                    headers = [f"SIP/2.0 {status}", *[f"{n}: {h[n]}" for n in ("Via","From","Call-ID","CSeq")],
                               "To: " + h["To"] + ("" if ";tag=" in h["To"] else ";tag=server"),
                               *extra, f"Content-Length: {len(content)}"]
                    writer.write(("\r\n".join(headers) + "\r\n\r\n").encode() + content)
            except asyncio.IncompleteReadError:
                finished.set_result(True)
            except Exception as exc:
                finished.set_exception(exc)
            finally:
                writer.close()

        async with await asyncio.start_server(peer, "127.0.0.1", 0) as server:
            sip = SIP(server.sockets[0].getsockname(), "pbx", "1001", "pw", lambda: None,
                      lambda *args: received.put_nowait(args))
            try:
                await sip.register()
                await sip.invite("1002", "+49309998877", 1, lambda early_media=False: None)
                sip.media.send(0, 160, b"X"*160)
                packet, addr = await asyncio.wait_for(loop.sock_recvfrom(rtp, 512), 1)
                assert packet[1] == 8 and packet[12:] == b"X"*160
                rtp.sendto(struct.pack("!BBHII", 0x80, 8, 65535, 100, 32) + b"y"*160, addr)
                assert await asyncio.wait_for(received.get(), 1) == (0, 100, 1, b"y"*160)
                rtp.sendto(struct.pack("!BBHII", 0x80, 8, 0, 260, 32) + b"z"*160, addr)
                assert await asyncio.wait_for(received.get(), 1) == (1, 260, 1, b"z"*160)
                await sip.dtmf("5")
                await sip.hangup()
            finally:
                await sip.close()
                rtp.close()
            await asyncio.wait_for(finished, 2)
        assert [m for m, _ in observed] == ["REGISTER","REGISTER","INVITE","INVITE","INFO","BYE","REGISTER","REGISTER"]
        assert observed[-1][1]["Expires"] == "0"
    asyncio.run(run())


def test_reorder_keeps_its_base_at_capacity_and_recovers_a_450_ms_lane_stall():
    async def run():
        loop = asyncio.get_running_loop()
        out = []
        reorder = Reorder(lambda seq, *_: out.append(seq))
        assert reorder.window_ms == 450
        # 128 queued frames behind a hole: the frame that fills it must be admitted.
        for seq in [*range(1, 129), 0, 129]:
            reorder.push(seq, b"x")
        assert out == list(range(130)) and reorder.dropped == 0
        reorder.close()

        out.clear()
        reorder = Reorder(lambda seq, *_: out.append(seq))
        for seq in range(2, 130):
            reorder.push(seq, b"x")
        reorder.push(400, b"x")                 # farther than everything queued: rejected
        assert (len(reorder.frames), reorder.expected, reorder.dropped) == (128, 0, 1)
        reorder.push(1, b"x")                   # nearer: replaces the farthest frame
        assert (len(reorder.frames), reorder.expected, reorder.dropped) == (128, 0, 2)
        assert 129 not in reorder.frames and 400 not in reorder.frames
        reorder.push(1, b"x")                   # redundant copy while queued
        assert reorder.duplicates == 1
        reorder.push(0, b"x")
        assert out == list(range(129))
        reorder.push(5, b"x")                   # redundant copy after delivery
        assert out == list(range(129)) and not reorder.frames
        reorder.close()

        # One lane stalls for 400 ms behind a retransmission: nothing is lost.
        out.clear()
        reorder = Reorder(lambda seq, *_: out.append(seq))
        for seq in range(1, 21):
            reorder.push(seq, b"x")
        await asyncio.sleep(.40)
        assert out == []
        reorder.push(0, b"x")
        assert out == list(range(21))
        # A hole older than the window is skipped once, and the late frame is stale.
        start = loop.time()
        reorder.push(22, b"x")
        while out[-1] != 22:
            await asyncio.sleep(.01)
        assert .44 <= loop.time() - start < .60
        reorder.push(21, b"x")
        assert out == [*range(21), 22]
        reorder.close()

        fast = Reorder(lambda seq, *_: out.append(seq), window_ms=150)
        start = loop.time()
        fast.push(1, b"x")
        while out[-1] != 1:
            await asyncio.sleep(.01)
        assert .14 <= loop.time() - start < .30
        fast.close()
    asyncio.run(run())


def test_lane_sends_control_first_and_sheds_old_audio_instead_of_closing():
    async def run():
        written = []

        class Transport:
            async def write(self, data):
                written.append(data)

        lane = Lane(Transport())
        audio = [AUDIO.pack(2, 0, seq, seq * 160, 0) + b"a" * 160 for seq in range(200)]
        for frame in audio:
            lane.put(frame)
        lane.put(message(dict(type="BYE", call_id="test-call")))
        assert (len(lane.audio_queue), lane.dropped_audio, lane.stopped) == (128, 72, False)
        task = asyncio.create_task(lane.send())
        await asyncio.sleep(.05)
        assert written[0][0] == 1 and json.loads(written[0][1:])["type"] == "BYE"
        assert written[1:] == audio[72:]
        lane.put(audio[0])
        lane.stop()
        await asyncio.wait_for(task, 1)
        assert len(written) == 129
    asyncio.run(run())


def test_redundant_lanes_mirror_each_frame_and_duplicates_are_delivered_once(tmp_path):
    async def run():
        gateway, cards = setup_gateway(tmp_path)
        async with await asyncio.start_server(gateway.tcp, "127.0.0.1", 0) as listener:
            client = await connect(listener.sockets[0].getsockname(), cards[0])
            zero = client[0]

            async def audio(lane, wait=1):
                frame = await asyncio.wait_for(client[lane].read(), wait)
                assert frame[0] == 2
                return AUDIO.unpack_from(frame), frame[AUDIO.size:]
            try:
                await zero.write(message(invite("9196", redundant_lanes="yes")))
                assert (await control(client))["type"] == "ERROR"
                await zero.write(message(invite("9196", redundant_lanes=True)))
                ringing = await control(client)
                assert (ringing["type"], ringing["early_media"]) == ("RINGING", False)
                assert (await control(client))["type"] == "ANSWER"
                # The client mirrors sequence 0 on lanes 0 and 8, sequence 1 on 1 and 9.
                for seq, lanes in ((0, (8, 0)), (1, (1, 9))):
                    for lane in lanes:
                        await client[lane].write(AUDIO.pack(2, lane, seq, seq * 160, 0) + bytes([seq + 1]) * 160)
                # Each frame is echoed once, itself mirrored with the stripe of its socket.
                for seq, lanes in ((0, (0, 8)), (1, (1, 9))):
                    for lane in lanes:
                        assert await audio(lane) == ((2, lane, seq, seq * 160, 0), bytes([seq + 1]) * 160)
                for lane in (0, 1, 8, 9):
                    with pytest.raises(asyncio.TimeoutError):
                        await audio(lane, .15)
                await zero.write(message(dict(type="BYE", call_id="test-call")))
                assert (await control(client))["type"] == "BYE"

                # Without negotiation only the primary lane carries the frame.
                await zero.write(message(invite("9196")))
                assert [(await control(client))["type"] for _ in range(2)] == ["RINGING", "ANSWER"]
                await client[0].write(AUDIO.pack(2, 0, 0, 0, 0) + b"p" * 160)
                assert (await audio(0))[0] == (2, 0, 0, 0, 0)
                with pytest.raises(asyncio.TimeoutError):
                    await audio(8, .15)
            finally:
                await asyncio.gather(*(lane.close() for lane in client))
    asyncio.run(run())


def test_sdp_audio_parser_accepts_only_usable_ipv4_answers():
    sdp = "v=0\r\nc=IN IP4 192.0.2.7\r\nm=audio 4000 RTP/AVP 0 101\r\na=sendrecv\r\n"
    assert parse_sdp_audio(sdp.encode(), 0) == ("192.0.2.7", 4000)
    assert parse_sdp_audio(sdp.replace("sendrecv", "sendonly").encode(), 0) == ("192.0.2.7", 4000)
    assert parse_sdp_audio(sdp.encode(), 8) is None
    for broken in (sdp.replace("4000", "0"), sdp.replace("4000", "70000"), sdp.replace("192.0.2.7", "192.0.2.999"),
                   sdp.replace("sendrecv", "inactive"), sdp.replace("IP4 192.0.2.7", "IP6 2001:db8::1"),
                   sdp.replace("RTP/AVP", "RTP/SAVP"), "", "v=0\r\n"):
        assert parse_sdp_audio(broken.encode(), 0) is None
    assert parse_sdp_audio(b"\xff\xfe", 0) is None


class FakePbx:
    """Scriptable SIP/TCP peer with one RTP socket, standing in for FreeSWITCH."""
    def __init__(self):
        self.observed, self.invites, self.held = [], {}, []
        self.mode, self.on_cancel = "early", "487"
        self.last = self.writer = None
        self.rtp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rtp.bind(("127.0.0.1", 0))
        self.rtp.setblocking(False)

    def sdp(self, payload_type=0):
        return f"v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio {self.rtp.getsockname()[1]} RTP/AVP {payload_type}\r\na=sendrecv\r\n".encode()

    def reply(self, h, status, extra=(), content=b""):
        headers = [f"SIP/2.0 {status}", *[f"{n}: {h[n]}" for n in ("Via", "From", "Call-ID", "CSeq")],
                   "To: " + h["To"] + ("" if ";tag=" in h["To"] else ";tag=server"),
                   *extra, f"Content-Length: {len(content)}"]
        self.writer.write(("\r\n".join(headers) + "\r\n\r\n").encode() + content)

    def final(self, call_id=None, sdp=True):
        """Answer with the usual SDP (True), without one (False), or with the given SDP bytes."""
        content = sdp if isinstance(sdp, bytes) else self.sdp() if sdp else b""
        extra = ["Contact: <sip:callee@127.0.0.1>"] + (["Content-Type: application/sdp"] if content else [])
        self.reply(self.invites[call_id or self.last][0], "200 OK", extra, content)

    def send_rtp(self, sequence, payload, call_id=None, source=None):
        packet = struct.pack("!BBHII", 0x80, 0, sequence, sequence * 160, 7) + payload
        (source or self.rtp).sendto(packet, ("127.0.0.1", self.invites[call_id or self.last][1]))

    def count(self, method, call_id=None):
        return sum(1 for m, h in self.observed if m == method and call_id in (None, h["Call-ID"]))

    async def seen(self, method, count=1, call_id=None):
        for _ in range(300):
            if self.count(method, call_id) >= count:
                return
            await asyncio.sleep(.01)
        raise AssertionError(f"{method} x{count} not observed: {[m for m, _ in self.observed]}")

    async def serve(self, reader, writer):
        self.writer = writer
        try:
            while True:
                lines = (await reader.readuntil(b"\r\n\r\n")).decode().rstrip().split("\r\n")
                method = lines[0].split()[0]
                h = dict(line.split(": ", 1) for line in lines[1:])
                body = await reader.readexactly(int(h["Content-Length"]))
                self.observed.append((method, h))
                if method == "ACK":
                    continue
                if method in ("REGISTER", "INVITE") and "Authorization" not in h:
                    self.reply(h, "401 Unauthorized",
                               ['WWW-Authenticate: Digest realm="pbx", nonce="xyz", algorithm=MD5, qop="auth"'])
                elif method == "INVITE":
                    self.last = h["Call-ID"]
                    self.invites[self.last] = (h, int(re.search(rb"m=audio (\d+) ", body)[1]))
                    if self.mode == "early":
                        self.reply(h, "183 Session Progress", ["Content-Type: application/sdp"], self.sdp())
                    elif self.mode == "ringing":
                        self.reply(h, "180 Ringing")
                elif method == "CANCEL":
                    self.reply(h, "200 OK")
                    pending = self.invites[h["Call-ID"]][0]
                    if self.on_cancel == "200":
                        self.final(h["Call-ID"])
                    elif self.on_cancel == "487":
                        self.reply(pending, "487 Request Terminated")
                    else:
                        self.held.append(pending)
                else:
                    self.reply(h, "200 OK")
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()


def test_sip_183_early_media_installs_the_rtp_peer_before_the_answer():
    async def run():
        loop = asyncio.get_running_loop()
        pbx, ringing, received = FakePbx(), [], asyncio.Queue()
        async with await asyncio.start_server(pbx.serve, "127.0.0.1", 0) as server:
            sip = SIP(server.sockets[0].getsockname(), "pbx", "1001", "pw", lambda dialog: None,
                      lambda *args: received.put_nowait(args))
            stranger = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                await sip.register()
                call = asyncio.create_task(sip.invite(
                    "030123456", "+49309998877", 0, lambda early_media=False: ringing.append(early_media)))
                await pbx.seen("INVITE", 2)
                while not ringing:
                    await asyncio.sleep(.01)
                assert ringing == [True] and not call.done()
                assert sip.media.peer == pbx.rtp.getsockname() and not sip.dialog.get("answered")
                # Only the announced endpoint may deliver early media.
                pbx.send_rtp(9, b"s" * 160, source=stranger)
                pbx.send_rtp(10, b"e" * 160)
                assert await asyncio.wait_for(received.get(), 1) == (0, 1600, 0, b"e" * 160)
                # A 200 without SDP keeps the endpoint that the 183 announced.
                pbx.final(sdp=False)
                dialog = await asyncio.wait_for(call, 2)
                assert dialog is sip.dialog and dialog["answered"] and sip.media.peer == pbx.rtp.getsockname()
                pbx.send_rtp(11, b"f" * 160)
                assert await asyncio.wait_for(received.get(), 1) == (1, 1760, 0, b"f" * 160)
                sip.media.send(0, 0, b"m" * 160)
                packet, _ = await asyncio.wait_for(loop.sock_recvfrom(pbx.rtp, 512), 1)
                assert packet[12:] == b"m" * 160
                await sip.hangup()
                await sip.hangup()
                assert pbx.count("BYE") == 1 and sip.dialog is None and sip.media is None

                # 180 without SDP reports plain ringing and the final SDP is then required.
                pbx.mode, ringing[:] = "ringing", []
                call = asyncio.create_task(sip.invite(
                    "030123456", "+49309998877", 0, lambda early_media=False: ringing.append(early_media)))
                await pbx.seen("INVITE", 4)
                while not ringing:
                    await asyncio.sleep(.01)
                assert ringing == [False] and sip.media.peer is None
                pbx.final(sdp=False)
                with pytest.raises(ValueError, match="unsupported FreeSWITCH SDP"):
                    await asyncio.wait_for(call, 2)
                await pbx.seen("BYE", 2)
                assert sip.dialog is None and sip.media is None
            finally:
                await sip.close()
                stranger.close()
                pbx.rtp.close()
    asyncio.run(run())


def test_early_media_reaches_the_browser_before_answer_and_cancel_races_stay_scoped(tmp_path):
    async def run():
        loop = asyncio.get_running_loop()
        pbx = FakePbx()
        async with await asyncio.start_server(pbx.serve, "127.0.0.1", 0) as sip_server:
            gateway, cards = setup_gateway(tmp_path, sip_peer=sip_server.sockets[0].getsockname(), sip_domain="pbx")
            async with await asyncio.start_server(gateway.tcp, "127.0.0.1", 0) as listener:
                client = await connect(listener.sockets[0].getsockname(), cards[0])
                zero = client[0]

                async def audio(lane):
                    frame = await asyncio.wait_for(client[lane].read(), 2)
                    assert frame[0] == 2
                    return AUDIO.unpack_from(frame), frame[AUDIO.size:]

                async def no_rtp():
                    with pytest.raises(asyncio.TimeoutError):
                        await asyncio.wait_for(loop.sock_recvfrom(pbx.rtp, 512), .2)

                def mic(seq):
                    return AUDIO.pack(2, seq % 16, seq, seq * 160, 0) + bytes([0x40 + seq]) * 160
                try:
                    # --- 183 early media, then answer -------------------------------------
                    await zero.write(message(invite("030123456", call_id="early")))
                    assert await control(client) == dict(type="RINGING", call_id="early", early_media=True)
                    pbx.send_rtp(500, b"r" * 160)
                    assert await audio(0) == ((2, 0, 0, 500 * 160, 0), b"r" * 160)
                    # The microphone and DTMF stay closed until the callee answers.
                    await zero.write(mic(0))
                    await no_rtp()
                    await zero.write(message(dict(type="DTMF", call_id="early", digit="1")))
                    assert await control(client) == dict(type="ERROR", reason="unexpected call control")
                    assert pbx.count("INFO") == 0
                    pbx.final(sdp=False)
                    assert await control(client) == dict(type="ANSWER", call_id="early")
                    # The ringback stream continues: the answer did not restart it.
                    pbx.send_rtp(501, b"t" * 160)
                    assert await audio(1) == ((2, 1, 1, 501 * 160, 0), b"t" * 160)
                    await zero.write(mic(0))
                    packet, _ = await asyncio.wait_for(loop.sock_recvfrom(pbx.rtp, 512), 1)
                    assert packet[12:] == bytes([0x40]) * 160
                    await zero.write(message(dict(type="DTMF", call_id="early", digit="1")))
                    await pbx.seen("INFO")
                    await zero.write(message(dict(type="BYE", call_id="early")))
                    assert (await control(client))["type"] == "BYE"
                    await pbx.seen("BYE")
                    early_id = pbx.last

                    # --- 183 -> CANCEL -> 487 -> ACK, with a redial before the 487 --------
                    pbx.on_cancel = "hold"
                    await zero.write(message(invite("030123456", call_id="cancelled")))
                    assert (await control(client))["early_media"] is True
                    cancelled_id = pbx.last
                    await zero.write(message(dict(type="BYE", call_id="cancelled")))
                    assert await control(client) == dict(type="BYE", call_id="cancelled", reason="hangup")
                    await pbx.seen("CANCEL", call_id=cancelled_id)
                    await zero.write(message(invite("030123456", call_id="redial")))
                    assert await control(client) == dict(type="RINGING", call_id="redial", early_media=True)
                    redial_id = pbx.last
                    assert redial_id != cancelled_id
                    acks = pbx.count("ACK", cancelled_id)
                    pbx.reply(pbx.held.pop(), "487 Request Terminated")
                    await pbx.seen("ACK", acks + 1, cancelled_id)
                    # The late cleanup of the cancelled dialog leaves the new call intact.
                    pbx.send_rtp(700, b"n" * 160, call_id=redial_id)
                    assert await audio(0) == ((2, 0, 0, 700 * 160, 0), b"n" * 160)
                    # Late RTP towards the cancelled call is not relayed.
                    pbx.send_rtp(701, b"o" * 160, call_id=cancelled_id)
                    pbx.final(redial_id)
                    assert await control(client) == dict(type="ANSWER", call_id="redial")
                    await zero.write(message(dict(type="BYE", call_id="redial")))
                    assert (await control(client))["type"] == "BYE"
                    await pbx.seen("BYE", call_id=redial_id)
                    assert pbx.count("BYE", cancelled_id) == 0

                    # --- CANCEL crossed by 200: ACK, then exactly one BYE ----------------
                    pbx.on_cancel = "200"
                    await zero.write(message(invite("030123456", call_id="crossed")))
                    assert (await control(client))["type"] == "RINGING"
                    crossed_id = pbx.last
                    await zero.write(message(dict(type="BYE", call_id="crossed")))
                    assert (await control(client))["type"] == "BYE"
                    await pbx.seen("BYE", call_id=crossed_id)

                    # --- CANCEL before any provisional response --------------------------
                    pbx.mode, pbx.on_cancel = "silent", "487"
                    await zero.write(message(invite("030123456", call_id="silent")))
                    await pbx.seen("INVITE", 2 * 5)
                    silent_id = pbx.last
                    await zero.write(message(dict(type="BYE", call_id="silent")))
                    assert await control(client) == dict(type="BYE", call_id="silent", reason="hangup")
                    await pbx.seen("CANCEL", call_id=silent_id)

                    # The operator is free again and no stale answer or BYE leaked.
                    await zero.write(message(invite("9196", call_id="after")))
                    assert [(await control(client))["type"] for _ in range(2)] == ["RINGING", "ANSWER"]
                    await asyncio.sleep(.1)
                    assert pbx.count("BYE", crossed_id) == 1 and pbx.count("BYE", silent_id) == 0
                    assert pbx.count("BYE", early_id) == 1 and pbx.count("BYE") == 3
                    assert gateway.operators["1001"].sip.dialog is None
                finally:
                    await asyncio.gather(*(lane.close() for lane in client))
                    pbx.rtp.close()
    asyncio.run(run())


def test_back_to_back_invite_and_bye_never_sends_a_sip_invite(tmp_path):
    async def run():
        pbx = FakePbx()
        async with await asyncio.start_server(pbx.serve, "127.0.0.1", 0) as sip_server:
            gateway, cards = setup_gateway(tmp_path, sip_peer=sip_server.sockets[0].getsockname(), sip_domain="pbx")
            async with await asyncio.start_server(gateway.tcp, "127.0.0.1", 0) as listener:
                client = await connect(listener.sockets[0].getsockname(), cards[0])
                zero = client[0]
                try:
                    # Both frames arrive in one segment: the BYE is handled before
                    # the task that would place the SIP call has run at all.
                    zero.writer.write(pack(message(invite("030123456", call_id="instant")))
                                      + pack(message(dict(type="BYE", call_id="instant"))))
                    await zero.writer.drain()
                    assert await control(client) == dict(type="BYE", call_id="instant", reason="hangup")
                    await asyncio.sleep(.3)
                    assert (pbx.count("INVITE"), pbx.count("CANCEL"), pbx.count("BYE")) == (0, 0, 0)
                    session = gateway.operators["1001"]
                    assert session.call is None and session.sip.dialog is None and session.sip.media is None
                    # The same race repeated, then a normal call: nothing is left behind.
                    for round_ in range(3):
                        zero.writer.write(pack(message(invite("030123456", call_id=f"again-{round_}")))
                                          + pack(message(dict(type="BYE", call_id=f"again-{round_}"))))
                    await zero.writer.drain()
                    assert [(await control(client))["call_id"] for _ in range(3)] == ["again-0", "again-1", "again-2"]
                    await zero.write(message(invite("030123456", call_id="real")))
                    assert await control(client) == dict(type="RINGING", call_id="real", early_media=True)
                    assert pbx.count("INVITE") == 2          # challenge and authenticated INVITE of "real" only
                    pbx.final()
                    assert await control(client) == dict(type="ANSWER", call_id="real")
                finally:
                    await asyncio.gather(*(lane.close() for lane in client))
                    pbx.rtp.close()
    asyncio.run(run())


def test_rtp_of_a_cancelled_sip_dialog_never_reaches_the_next_call(tmp_path):
    async def run():
        pbx = FakePbx()
        pbx.on_cancel = "hold"
        async with await asyncio.start_server(pbx.serve, "127.0.0.1", 0) as sip_server:
            gateway, cards = setup_gateway(tmp_path, sip_peer=sip_server.sockets[0].getsockname(), sip_domain="pbx")
            async with await asyncio.start_server(gateway.tcp, "127.0.0.1", 0) as listener:
                client = await connect(listener.sockets[0].getsockname(), cards[0])
                zero = client[0]

                async def quiet(lane):
                    with pytest.raises(asyncio.TimeoutError):
                        await asyncio.wait_for(client[lane].read(), .25)
                try:
                    await zero.write(message(invite("030123456", call_id="ringing")))
                    assert await control(client) == dict(type="RINGING", call_id="ringing", early_media=True)
                    cancelled_id = pbx.last
                    session = gateway.operators["1001"]
                    media = session.sip.media
                    pbx.send_rtp(40, b"a" * 160)
                    assert (await asyncio.wait_for(zero.read(), 1))[AUDIO.size:] == b"a" * 160

                    await zero.write(message(dict(type="BYE", call_id="ringing")))
                    assert (await control(client))["type"] == "BYE"
                    await pbx.seen("CANCEL", call_id=cancelled_id)
                    # The media is detached at once, long before the 487 arrives.
                    assert media.peer is None and session.sip.media is None and media.sock.is_closing()

                    # The far end keeps sending ringback while the operator starts an echo call.
                    await zero.write(message(invite("9196", call_id="echo")))
                    assert [(await control(client))["type"] for _ in range(2)] == ["RINGING", "ANSWER"]
                    for sequence in range(41, 46):
                        pbx.send_rtp(sequence, b"L" * 160, call_id=cancelled_id)
                    for lane in range(5):
                        await quiet(lane)
                    # Even a frame injected past the socket is refused by the ownership check.
                    media.receive(7, 1120, 0, b"L" * 160)
                    session.sip_audio(7, 1120, 0, b"L" * 160)
                    await quiet(7)
                    # The echo call itself is unaffected.
                    frame = AUDIO.pack(2, 0, 0, 0, 0) + b"e" * 160
                    await zero.write(frame)
                    assert await asyncio.wait_for(zero.read(), 1) == frame

                    pbx.reply(pbx.held.pop(), "487 Request Terminated")
                    await pbx.seen("ACK", 2, cancelled_id)
                    pbx.send_rtp(46, b"L" * 160, call_id=cancelled_id)
                    await quiet(1)
                    assert session.call.cid == "echo" and pbx.count("BYE") == 0
                finally:
                    await asyncio.gather(*(lane.close() for lane in client))
                    pbx.rtp.close()
    asyncio.run(run())


def test_final_sdp_that_disables_audio_fails_the_call_instead_of_answering_on_the_early_peer(tmp_path):
    async def run():
        pbx = FakePbx()
        port = pbx.rtp.getsockname()[1]
        disabled = {
            "port 0": b"v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio 0 RTP/AVP 0\r\n",
            "inactive": f"v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio {port} RTP/AVP 0\r\na=inactive\r\n".encode(),
            "other payload type": f"v=0\r\nc=IN IP4 127.0.0.1\r\nm=audio {port} RTP/AVP 18\r\n".encode(),
        }
        async with await asyncio.start_server(pbx.serve, "127.0.0.1", 0) as sip_server:
            # SIP layer: the provisional peer is not kept when the final SDP is unusable.
            ringing = []
            sip = SIP(sip_server.sockets[0].getsockname(), "pbx", "1001", "pw", lambda dialog: None, lambda *args: None)
            try:
                await sip.register()
                for round_, (name, sdp) in enumerate(disabled.items(), 1):
                    call = asyncio.create_task(sip.invite(
                        "030123456", "+49309998877", 0, lambda early_media=False: ringing.append(early_media)))
                    while len(ringing) < round_:
                        await asyncio.sleep(.01)
                    assert ringing[-1] is True and sip.media.peer == pbx.rtp.getsockname(), name
                    pbx.final(sdp=sdp)
                    with pytest.raises(ValueError, match="unsupported FreeSWITCH SDP"):
                        await asyncio.wait_for(call, 2)
                    await pbx.seen("BYE", round_)
                    assert sip.dialog is None and sip.media is None, name
                # An omitted final SDP still keeps the endpoint of the 183.
                call = asyncio.create_task(sip.invite("030123456", "+49309998877", 0, lambda early_media=False: None))
                await pbx.seen("INVITE", 8)
                pbx.final(sdp=False)
                assert (await asyncio.wait_for(call, 2))["answered"] and sip.media.peer == pbx.rtp.getsockname()
            finally:
                await sip.close()

            # Gateway: the browser gets ERROR and BYE, never ANSWER, and no media.
            gateway, cards = setup_gateway(tmp_path, sip_peer=sip_server.sockets[0].getsockname(), sip_domain="pbx")
            async with await asyncio.start_server(gateway.tcp, "127.0.0.1", 0) as listener:
                client = await connect(listener.sockets[0].getsockname(), cards[0])
                try:
                    byes = pbx.count("BYE")
                    await client[0].write(message(invite("030123456", call_id="hold")))
                    assert await control(client) == dict(type="RINGING", call_id="hold", early_media=True)
                    pbx.final(sdp=disabled["port 0"])
                    assert await control(client) == dict(type="ERROR", call_id="hold", reason="unsupported FreeSWITCH SDP")
                    assert await control(client) == dict(type="BYE", call_id="hold", reason="FreeSWITCH call failed")
                    await pbx.seen("BYE", byes + 1)
                    pbx.send_rtp(90, b"s" * 160)
                    with pytest.raises(asyncio.TimeoutError):
                        await asyncio.wait_for(client[0].read(), .25)
                    assert gateway.operators["1001"].call is None
                finally:
                    await asyncio.gather(*(lane.close() for lane in client))
                    pbx.rtp.close()
    asyncio.run(run())


def test_keepalive_ping_pong_on_all_lanes_and_rejects_other_control_on_nonzero_lanes(tmp_path):
    async def run():
        gateway, cards = setup_gateway(tmp_path)
        async with await asyncio.start_server(gateway.tcp, "127.0.0.1", 0) as listener:
            client = await connect(listener.sockets[0].getsockname(), cards[0])
            try:
                for lane_id in (0, 1, 15):
                    await client[lane_id].write(message(dict(type="PING", lane_id=lane_id, ts=12345 + lane_id)))
                    reply = await asyncio.wait_for(client[lane_id].read(), 2)
                    assert reply[0] == 1
                    assert json.loads(reply[1:]) == dict(type="PONG", lane_id=lane_id, ts=12345 + lane_id)
                # Non-PING control frames remain forbidden on non-zero lanes and close only that lane cleanly.
                await client[5].write(message(invite("9196", call_id="bad-lane-ctl")))
                with pytest.raises((asyncio.IncompleteReadError, ConnectionError, EOFError)):
                    await asyncio.wait_for(client[5].read(), 2)
                # Lane 0 stays healthy and still answers keepalives.
                await client[0].write(message(dict(type="PING", lane_id=0, ts=99999)))
                reply0 = await asyncio.wait_for(client[0].read(), 2)
                assert json.loads(reply0[1:]) == dict(type="PONG", lane_id=0, ts=99999)
            finally:
                await asyncio.gather(*(lane.close() for lane in client), return_exceptions=True)
    asyncio.run(run())


@pytest.mark.parametrize("outage", ["fin", "blackhole", "all-lanes"])
def test_control_resume_preserves_sip_dialog_and_rtp_in_both_directions(tmp_path, monkeypatch, outage):
    from server import i2phone_server as phone
    monkeypatch.setattr(phone, "CONTROL_PING_INTERVAL", .05)
    monkeypatch.setattr(phone, "CONTROL_PONG_TIMEOUT", .15)
    monkeypatch.setattr(phone, "CONTROL_GRACE", .65)

    async def run():
        loop = asyncio.get_running_loop()
        pbx = FakePbx()
        blocked = False
        async with await asyncio.start_server(pbx.serve, "127.0.0.1", 0) as sip:
            gateway, cards = setup_gateway(tmp_path, sip_peer=sip.sockets[0].getsockname(), sip_domain="pbx")
            async with await asyncio.start_server(gateway.tcp, "127.0.0.1", 0) as listener:
                address = listener.sockets[0].getsockname()

                async def relay(reader, writer):
                    upstream, remote = await asyncio.open_connection(*address)
                    async def copy(src, dst):
                        while data := await src.read(65536):
                            if not blocked:
                                dst.write(data)
                                await dst.drain()
                    tasks = [asyncio.create_task(copy(reader, remote)), asyncio.create_task(copy(upstream, writer))]
                    try:
                        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                    finally:
                        for task in tasks:
                            task.cancel()
                        await asyncio.gather(*tasks, return_exceptions=True)
                        writer.close()
                        remote.close()

                async with await asyncio.start_server(relay, "127.0.0.1", 0) as entrance:
                    info = {}
                    lanes = await connect(address, cards[0], resume=info, control_address=entrance.sockets[0].getsockname())
                    session = gateway.sessions[info["sid"]]
                    async def open_with(proof):
                        stream = Tcp(*await asyncio.open_connection(*address))
                        await stream.write(message(proof, b""))
                        return stream, json.loads(await asyncio.wait_for(stream.read(), 1))
                    async def reject(proof):
                        stream, reply = await open_with(proof)
                        assert reply["type"] == "ERROR"
                        await stream.close()
                    async def await_grace():
                        async with asyncio.timeout(2):
                            while session.control_grace is None:
                                await asyncio.sleep(.005)
                    async def read_lane(index):
                        while True:
                            frame = await asyncio.wait_for(lanes[index].read(), 1)
                            if frame[0] != 1:
                                return frame
                            msg = json.loads(frame[1:])
                            if msg['type'] != 'PING':
                                return msg
                            await lanes[index].write(message({**msg, 'type': 'PONG'}))
                    async def media(seq):
                        marker = bytes([93 + seq]) * 160
                        await lanes[1].write(AUDIO.pack(2, 1, seq, seq * 160, 0) + marker)
                        packet, _ = await asyncio.wait_for(loop.sock_recvfrom(pbx.rtp, 512), 1)
                        assert packet[12:] == marker
                        back = bytes([156 + seq]) * 160
                        peer_lane = sorted(session.lanes)[seq % len(session.lanes)]
                        pbx.send_rtp(400 + seq, back)
                        assert (await read_lane(peer_lane))[AUDIO.size:] == back
                    try:
                        await lanes[0].write(message(invite("030123456", call_id="continuity")))
                        assert (await read_lane(0))["type"] == "RINGING"
                        pbx.final(sdp=False)
                        assert (await read_lane(0))["type"] == "ANSWER"
                        sip_id, call = pbx.last, session.call
                        before = (pbx.count("REGISTER"), pbx.count("INVITE"))
                        await media(0)
                        # Healthy control ownership cannot be duplicated, even with a fresh valid signature.
                        await reject(auth(cards[0], info["sid"], 0, info["token"]))
                        if outage == "all-lanes":
                            await asyncio.gather(*(lane.close() for lane in lanes))
                        elif outage == "fin":
                            await lanes[0].close()
                        else:
                            blocked = True  # Keep both TCP sockets open and silently discard all control traffic.
                        await await_grace()
                        assert session.call is call and not call.ended
                        if outage == "all-lanes":
                            async with asyncio.timeout(2):
                                while session.lanes:
                                    await asyncio.sleep(.005)
                            assert gateway.operators[session.ext] is session
                        else:
                            await media(1)
                        bad = auth(cards[0], info["sid"], 0)
                        bad["resume_token"] = info["token"]  # old transcript does not bind the token
                        await reject(bad)
                        await reject(auth(cards[0], info["sid"], 0, "f" * 64))
                        await reject(auth(cards[1], info["sid"], 0, info["token"]))
                        proof = auth(cards[0], info["sid"], 0, info["token"])
                        restored, ack = await open_with(proof)
                        assert ack["control_resumed"] and ack["session_id"] == info["sid"]
                        assert ack["call_state"]["call_id"] == "continuity" and ack["call_state"]["answered"]
                        await lanes[0].close()
                        lanes[0] = restored
                        await reject(proof)  # same signed nonce cannot take control again
                        if outage == "all-lanes":
                            for index in range(1, 16):
                                lanes[index], ack = await open_with(auth(cards[0], info["sid"], index, info["token"]))
                                assert ack["type"] == "AUTH_OK"
                            await media(1)
                        await media(2)
                        assert session.call is call and pbx.last == sip_id
                        assert (pbx.count("REGISTER"), pbx.count("INVITE")) == before
                        assert pbx.count("BYE") == 0
                        await restored.close()
                        await await_grace()
                        await pbx.seen("BYE", call_id=sip_id)
                        assert session.closed and info["sid"] not in gateway.sessions and call.ended
                        await reject(auth(cards[0], info["sid"], 0, info["token"]))
                        assert not gateway.sessions and pbx.count("BYE") == 1
                    finally:
                        await asyncio.gather(*(lane.close() for lane in lanes))
                        await session.close()
                        pbx.rtp.close()
    asyncio.run(run())


@pytest.mark.parametrize(("ack_delivered", "path_proof"), [(True, False), (False, False), (False, True)])
def test_resume_claim_owns_the_grace_deadline_while_auth_ok_is_being_written(tmp_path, monkeypatch, ack_delivered, path_proof):
    from server import i2phone_server as phone
    monkeypatch.setattr(phone, "CONTROL_GRACE", .3 if path_proof else .1)

    async def run():
        gateway, cards = setup_gateway(tmp_path)
        async with await asyncio.start_server(gateway.tcp, "127.0.0.1", 0) as listener:
            address = listener.sockets[0].getsockname()
            info = {}
            lanes = await connect(address, cards[0], resume=info, call_control=path_proof)
            session = gateway.sessions[info["sid"]]
            entered, release = asyncio.Event(), asyncio.Event()
            original = Tcp.write
            async def delayed_ack(stream, data):
                if b'"control_resumed":true' in data:
                    entered.set()
                    await release.wait()
                    if not ack_delivered:
                        raise ConnectionResetError()
                await original(stream, data)
            monkeypatch.setattr(Tcp, "write", delayed_ack)
            try:
                await lanes[0].write(message(invite("9196")))
                if path_proof:
                    assert (await control(lanes))["type"] == "CALL_CREATED"
                assert (await control(lanes))["type"] == "RINGING"
                assert (await control(lanes))["type"] == "ANSWER"
                await lanes[0].close()
                async with asyncio.timeout(1):
                    while session.control_grace is None:
                        await asyncio.sleep(.001)
                original_deadline = session.control_grace.when()
                resumed = Tcp(*await asyncio.open_connection(*address))
                lanes[0] = resumed
                await resumed.write(message(auth(cards[0], info["sid"], 0, info["token"]), b""))
                await asyncio.wait_for(entered.wait(), 1)
                if path_proof:
                    challenge = json.loads((await lanes[4].read())[1:])
                    await asyncio.sleep(.15)
                    await lanes[4].write(message({**challenge, "type": "PONG"}))
                    assert json.loads((await lanes[4].read())[1:])["type"] == "CALL_PATH_OK"
                await asyncio.sleep(max(0, original_deadline - asyncio.get_running_loop().time()) + .03)
                assert session.control_grace is None and session.call and not session.closed
                release.set()
                if ack_delivered:
                    assert json.loads(await resumed.read())["control_resumed"]
                    assert session.call.answered and not session.closed
                else:
                    with pytest.raises(asyncio.IncompleteReadError):
                        await resumed.read()
                    if path_proof:
                        assert not session.closed and session.control_grace.when() > original_deadline
                        async with asyncio.timeout(1):
                            while not session.closed:
                                await asyncio.sleep(.01)
                    assert session.closed and info["sid"] not in gateway.sessions
            finally:
                release.set()
                await session.close()
                await asyncio.gather(*(lane.close() for lane in lanes))
    asyncio.run(run())
