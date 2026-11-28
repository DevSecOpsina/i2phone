import asyncio
import base64
import json
import random
import secrets
import statistics
import struct
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from server import cardgen
from server.i2phone_server import AUDIO, Gateway, Reorder, Tcp, auth_bytes, message, pack
from server.sip_bridge import SIP, verified_header


# A public test Destination with a four-byte key certificate.
DEST = base64.b64encode(bytes(range(128)) * 3 + bytes.fromhex("05000400070004")).decode()
B32 = "vh4fnsjww63wl347yrj34gmohbatpv3aeldm5gau355xhjwpv4nq.b32.i2p"


def credential(ext):
    return cardgen.generate(ext, DEST, "wss://example.test/stream", "A" * 43,
                            "https://example.test/snapshot.tar.gz", "0" * 64)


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
    assert "I2PHONE-CARD-V2" in raw_v2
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


def auth(card, sid, lane):
    data = dict(type="AUTH", protocol="I2PHONE/1", session_id=sid, lane_id=lane, total_lanes=16,
                operator_extension=card["operator_extension"], client_pubkey_hex=card["client_ed25519_pubkey_hex"],
                timestamp_ms=time.time_ns() // 1000000, nonce_hex=secrets.token_hex(16))
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(card["client_ed25519_seed_hex"]))
    data["signature_hex"] = key.sign(auth_bytes(data)).hex()
    return data


async def connect(address, card):
    sid = secrets.token_hex(16)

    async def lane(index):
        stream = Tcp(*await asyncio.open_connection(*address))
        await stream.write(message(auth(card, sid, index), b""))
        assert json.loads(await stream.read()) == dict(type="AUTH_OK", server_b32=B32, session_id=sid, lane_id=index)
        return stream
    streams = await asyncio.gather(*(lane(i) for i in range(16)))
    await streams[0].write(message(dict(type="REGISTER")))
    assert (await control(streams))["type"] == "REGISTERED"
    return streams


async def control(streams):
    frame = await asyncio.wait_for(streams[0].read(), 3)
    assert frame[0] == 1
    return json.loads(frame[1:])


def setup_gateway(tmp_path):
    cards = [credential(ext) for ext in ("1001", "1002")]
    reg = tmp_path / "authorized-cards.json"
    for card in cards:
        cardgen.provision(reg, tmp_path / card["card_id"], card)
    return Gateway(reg, B32), cards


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
                assert asyncio.get_running_loop().time() - start >= .14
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
                await sip.invite("1002", "+49309998877", 1, lambda: None)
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
