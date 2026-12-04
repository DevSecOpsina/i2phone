"""I2PHONE/1 authenticated TCP and binary WebSocket voice gateway."""
import argparse
import asyncio
from collections import deque
from contextlib import suppress
import json
import math
from pathlib import Path
import re
import secrets
import struct
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if __package__:
    from .trial import DURATION, TrialLedger
    from .cardgen import number
    from .free_sms import submit as submit_sms
    from .sip_bridge import SIP
else:
    from trial import DURATION, TrialLedger
    from cardgen import number
    from free_sms import submit as submit_sms
    from sip_bridge import SIP

LANES, MAX_FRAME = 16, 16 * 1024
REGISTRATION_PROBE_TIMEOUT = 15
CONTROL_GRACE = 30
CONTROL_PING_INTERVAL = 4
CONTROL_PONG_TIMEOUT = 10
CALL_PATH_INTERVAL = 10
AUDIO = struct.Struct("!BBIIB")


def pack(body):
    return len(body).to_bytes(4, "big") + body


def message(data, kind=b"\x01"):
    return kind + json.dumps(data, separators=(",", ":")).encode()


def auth_bytes(auth):
    transcript = "|".join(str(auth[k]) for k in ("protocol", "session_id", "lane_id", "operator_extension",
                                                 "timestamp_ms", "nonce_hex"))
    if "resume_token" in auth:
        transcript += "|RESUME1|" + auth["resume_token"]
    return transcript.encode("ascii")


class Reorder:
    """Release consecutive frames immediately. Age out a hole after the jitter window."""
    CAPACITY = 128

    def __init__(self, deliver, window_ms=450):
        self.deliver = deliver
        self.window_ms = window_ms
        self.expected = 0
        self.frames = {}
        self.timer = None
        self.duplicates = self.dropped = 0
        self.loop = asyncio.get_running_loop()

    def push(self, seq, *frame):
        # Unwrap around the next sequence. Stale packets include redundant
        # copies of frames that were already delivered.
        distance = (seq - self.expected) & 0xffffffff
        if distance >= 0x80000000:
            return
        abs_seq = self.expected + distance
        if abs_seq in self.frames:
            self.duplicates += 1
            return
        # The frame that fills the hole is always admitted, so a full buffer
        # drains instead of losing its base. Otherwise keep the nearest frames.
        if abs_seq != self.expected and len(self.frames) >= self.CAPACITY:
            farthest = max(self.frames)
            self.dropped += 1
            if abs_seq > farthest:
                return
            del self.frames[farthest]
        self.frames[abs_seq] = (self.loop.time(), (seq, *frame))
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
            self.timer = self.loop.call_at(first_seen + self.window_ms / 1000.0, self.expire)

    def expire(self):
        if self.frames:
            self.expected = min(self.frames)
            self.drain()

    def close(self):
        if self.timer:
            self.timer.cancel()
            self.timer = None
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
    """Outbound queue of one lane. Control frames always leave before audio."""
    AUDIO_CAPACITY = 128

    def __init__(self, transport):
        self.transport = transport
        self.challenge = None
        self.path_challenge = None
        self.answered = None
        self.control_queue = deque()
        self.audio_queue = deque()
        self.dropped_audio = 0
        self.stopped = False
        self.replaceable = False
        self.resume_deadline = None
        self.wake = asyncio.Event()

    def put(self, data):
        if self.stopped:
            return
        if data[:1] == b"\x02":
            # Late audio is worthless: shed the oldest frame, keep the lane.
            if len(self.audio_queue) >= self.AUDIO_CAPACITY:
                self.audio_queue.popleft()
                self.dropped_audio += 1
            self.audio_queue.append(data)
        else:
            self.control_queue.append(data)
        self.wake.set()

    def purge_audio(self):
        self.audio_queue.clear()

    async def send(self):
        while True:
            if self.control_queue:
                data = self.control_queue.popleft()
            elif self.audio_queue:
                data = self.audio_queue.popleft()
            elif self.stopped:
                return
            else:
                self.wake.clear()
                await self.wake.wait()
                continue
            await asyncio.wait_for(self.transport.write(data), 10)

    def stop(self):
        # Explicit close or the unregistered deadline. Pending control still leaves.
        self.stopped = True
        self.audio_queue.clear()
        self.wake.set()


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
    def __init__(self, owner, cid, target, codec, peer, redundant=False, window_ms=450):
        self.owner, self.cid, self.target, self.codec, self.peer = owner, cid, target, codec, peer
        self.token = secrets.token_hex(16)
        self.redundant, self.window_ms = redundant, window_ms
        # early_media opens only the SIP to browser direction. answered opens
        # the microphone path and DTMF.
        self.early_media = self.answered = self.ended = False
        self.trial_timer = None
        self.exhausted = set()
        self.ringing = None
        self.buffers = {}
        self.task = self.dialog = None

    def start_media(self):
        # Idempotent: an ANSWER after early media keeps the reorder state.
        for member in (self.owner, self.peer):
            if member and member not in self.buffers:
                self.buffers[member] = Reorder(lambda *args, m=member: self.route(m, *args), self.window_ms)

    def answer(self):
        if self.answered or self.ended:
            return
        trials = [member.ext for member in (self.owner, self.peer) if member and member.record.get("trial")]
        if trials:
            try:
                self.exhausted = self.owner.gateway.trials.charge(trials)
            except ValueError as exc:
                self.stop_trial(str(exc))
                return
            self.trial_timer = asyncio.get_running_loop().call_later(DURATION, self.stop_trial)
        self.answered = True
        self.start_media()

    def stop_trial(self, reason="Trial call reached 30 seconds"):
        if self.ended:
            return
        self.end(reason)
        if self.dialog and self.owner.sip:
            asyncio.create_task(self.owner.sip.hangup(self.dialog))

    def route(self, source, seq, timestamp, codec, payload):
        if self.ended or source.call is not self:
            return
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
        if self.ended:
            return
        self.ended = True
        if self.trial_timer:
            self.trial_timer.cancel()
        if self.task and self.task is not asyncio.current_task():
            self.task.cancel()
        for buffer in self.buffers.values():
            buffer.close()
        self.buffers.clear()
        for member in (self.owner, self.peer):
            if member and member.call is self:
                member.call = None
                member.stop_path_probes()
                # Audio of the retired call must not trail into the next one.
                bye = dict(call_id=self.cid, reason=reason)
                if member.call_control:
                    bye["call_token"] = self.token
                for index, lane in member.lanes.items():
                    lane.purge_audio()
                    if index and member.call_control:
                        lane.put(message(dict(type="BYE", **bye)))
                member.control("BYE", **bye)
                if member.ext in self.exhausted:
                    asyncio.create_task(member.close())


class Session:
    def __init__(self, gateway, identity, extension, record):
        self.gateway, self.identity, self.ext, self.record = gateway, identity, extension, record
        self.lanes = {}
        self.registration_probe = None
        self.resume_token = None
        self.call_control = False
        self.control_grace = None
        self.path_timer = None
        self.proven_lane = None
        self.proven_at = 0
        self.expiring = False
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
            if self.call_control and self.call and kind in ("CALL_CREATED", "INVITE", "RINGING", "ANSWER"):
                fields["call_token"] = self.call.token
            self.lanes[0].put(message(dict(type=kind, **fields)))

    def call_state(self):
        if not self.call:
            return None
        state = dict(call_id=self.call.cid, answered=self.call.answered, early_media=self.call.early_media)
        if self.call_control:
            state["call_token"] = self.call.token
        return state

    def stop_path_probes(self):
        if self.path_timer is not None:
            self.path_timer.cancel()
            self.path_timer = None
        self.proven_lane = None
        for lane in self.lanes.values():
            lane.path_challenge = None

    def control_deadline(self):
        if self.control_grace is not None:
            return self.control_grace.when()
        # A replacement owns the deadline until its AUTH_OK write succeeds.
        control = self.lanes.get(0)
        return control.resume_deadline if control else None

    def probe_path(self, lane):
        if not self.call_control or not self.call or self.control_deadline() is None:
            return
        now = asyncio.get_running_loop().time()
        # One outstanding proof per lane. A slow but live path can complete its round trip.
        if not lane.path_challenge or now - lane.path_challenge[1] >= CONTROL_GRACE:
            lane.path_challenge = (secrets.token_hex(16), now)
        nonce, _issued = lane.path_challenge
        lane.put(message(dict(type="PING", purpose="call_control_v1", call_id=self.call.cid,
                              call_token=self.call.token, nonce=nonce)))

    def probe_paths(self):
        self.path_timer = None
        if not self.call_control or not self.call or self.control_deadline() is None:
            return
        loop = asyncio.get_running_loop()
        if self.proven_lane in self.lanes.values() and loop.time() - self.proven_at < 2 * CALL_PATH_INTERVAL:
            self.probe_path(self.proven_lane)
        else:
            for index, lane in self.lanes.items():
                if index:
                    self.probe_path(lane)
        self.path_timer = loop.call_later(CALL_PATH_INTERVAL, self.probe_paths)

    def confirm_path(self, lane, msg):
        deadline, call = self.control_deadline(), self.call
        loop = asyncio.get_running_loop()
        now = loop.time()
        if (deadline is None or not call or not lane.path_challenge or now >= deadline
                or now - lane.path_challenge[1] >= CONTROL_GRACE
                or msg.get("purpose") != "call_control_v1" or msg.get("nonce") != lane.path_challenge[0]
                or msg.get("call_id") != call.cid or msg.get("call_token") != call.token):
            return
        lane.path_challenge = None
        self.proven_lane, self.proven_at = lane, now
        if self.control_grace is not None:
            self.control_grace.cancel()
            self.control_grace = loop.call_at(now + CONTROL_GRACE, self.expire_control)
        else:
            self.lanes[0].resume_deadline = now + CONTROL_GRACE
        lane.put(message(dict(type="CALL_PATH_OK", call_id=call.cid, call_token=call.token, nonce=msg["nonce"])))

    async def scoped_bye(self, lane, msg):
        cid, token = msg.get("call_id"), msg.get("call_token")
        if (not isinstance(cid, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", cid)
                or not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{32}", token)):
            raise ValueError("invalid call reference")
        call = self.call
        ended = bool(call and call.cid == cid and secrets.compare_digest(call.token, token))
        if ended:
            call.end()
        # Report the local call state. A duplicate always describes the same incarnation.
        lane.put(message(dict(type="BYE_ACK", call_id=cid, call_token=token, status="ended" if ended else "inactive")))
        if ended and self.sip and call.dialog:
            await self.sip.hangup(call.dialog)

    async def watch_control(self, lane):
        # A half-open stream may report neither EOF nor backpressure. Only an
        # active call on a negotiated connection needs a heartbeat.
        while True:
            await asyncio.sleep(CONTROL_PING_INTERVAL)
            if not self.resume_token or not self.call:
                continue
            lane.challenge = secrets.token_hex(16)
            lane.answered = asyncio.Event()
            lane.put(message(dict(type="PING", purpose="control_resume_v1", nonce=lane.challenge)))
            try:
                await asyncio.wait_for(lane.answered.wait(), CONTROL_PONG_TIMEOUT)
            except asyncio.TimeoutError:
                return
            finally:
                lane.challenge = None

    def expire_control(self):
        if self.control_grace is not None:
            # Mark this session ineligible for late AUTH before scheduling SIP cleanup.
            self.expiring = True
            self.control_grace = None
            asyncio.create_task(self.close())

    async def detached(self, index, lane):
        if self.lanes.get(index) is not lane:
            return
        del self.lanes[index]
        if self.closed or self.expiring or self.control_grace is not None:
            return
        if index == 0 and lane.resume_deadline is not None:
            # Failed ACKs must not buy more time, even if the caller keeps trying.
            loop = asyncio.get_running_loop()
            if loop.time() >= lane.resume_deadline:
                await self.close()
            else:
                self.control_grace = loop.call_at(lane.resume_deadline, self.expire_control)
                if self.path_timer is None:
                    self.probe_paths()
        elif index == 0 and self.resume_token and self.registered and self.call:
            loop = asyncio.get_running_loop()
            self.control_grace = loop.call_later(CONTROL_GRACE, self.expire_control)
            if self.call_control:
                self.probe_paths()
        elif (index == 0 or not self.lanes) and self.control_grace is None:
            await self.close()

    def audio(self, seq, timestamp, codec, payload):
        if not self.lanes:
            return
        ids = sorted(self.lanes)
        if self.call_control and len(ids) > 1 and ids[0] == 0:
            ids = ids[1:]
        primary = seq % len(ids)
        targets = [ids[primary]]
        if self.call and self.call.redundant and len(ids) >= 2:
            # The copy travels half the pool away so one stalled lane cannot hold both.
            targets.append(ids[(primary + len(ids) // 2) % len(ids)])
        for lane in targets:
            self.lanes[lane].put(AUDIO.pack(2, lane, seq & 0xffffffff, timestamp & 0xffffffff, codec) + payload)

    def sip_audio(self, seq, timestamp, codec, payload):
        # Checked on every RTP packet: the frame must belong to the SIP dialog
        # of the current call. An echo, tone or operator call owns no dialog.
        call = self.call
        dialog = call.dialog if call else None
        if (dialog is None or call.peer or not self.sip or dialog is not self.sip.dialog
                or dialog.get("cancelled") or dialog.get("released")):
            return
        if call.answered or call.early_media:
            self.audio(seq, timestamp, codec, payload)

    def sip_bye(self, dialog):
        call = self.call
        if call and call.dialog is dialog:
            call.end("FreeSWITCH hung up")

    async def register(self, resume=False, call_control=False):
        if len(self.lanes) != LANES:
            raise ValueError("REGISTER requires 16 authenticated lanes")
        if self.record.get("trial"):
            self.gateway.trials.check(self.ext)
        capabilities = {"trial": True} if self.record.get("trial") else {}
        if self.registered:
            if self.resume_token:
                capabilities["control_resume_v1"] = self.resume_token
            if self.call_control:
                capabilities["call_control_v1"] = True
            self.control("REGISTERED", operator_extension=self.ext, lanes=LANES, free_sms=True, **capabilities)
            return
        if self.ext in self.gateway.registering:
            raise ValueError("operator registration in progress")
        self.gateway.registering.add(self.ext)
        try:
            previous = self.gateway.operators.get(self.ext)
            if previous:
                if previous.call or await previous.answers_probe() or previous.call:
                    raise ValueError("operator already registered")
                await previous.close()
            if self.closed or len(self.lanes) != LANES:
                raise ValueError("registration interrupted")
            self.gateway.operators[self.ext] = self
            if self.gateway.sip_peer:
                self.sip = SIP(self.gateway.sip_peer, self.gateway.sip_domain,
                               self.record.get("sip_user", self.ext), self.record.get("gateway_sip_password", self.record["sip_password"]),
                               self.sip_bye, self.sip_audio)
                await self.sip.register()
            self.registered = True
            if resume:
                self.resume_token = secrets.token_hex(32)
                capabilities["control_resume_v1"] = self.resume_token
                if call_control:
                    self.call_control = True
                    capabilities["call_control_v1"] = True
            self.deadline.cancel()
            self.control("REGISTERED", operator_extension=self.ext, lanes=LANES, free_sms=True, **capabilities)
        except BaseException:
            if self.gateway.operators.get(self.ext) is self:
                del self.gateway.operators[self.ext]
            if self.sip:
                await self.sip.close()
                self.sip = None
            raise
        finally:
            self.gateway.registering.discard(self.ext)

    async def answers_probe(self):
        # Only another fully authenticated registration can trigger this check.
        nonce, answered = secrets.token_hex(16), asyncio.get_running_loop().create_future()
        self.registration_probe = (nonce, answered)
        self.control("PING", nonce=nonce)
        try:
            return await asyncio.wait_for(answered, REGISTRATION_PROBE_TIMEOUT)
        except asyncio.TimeoutError:
            return False
        finally:
            self.registration_probe = None

    async def external(self, call, caller):
        def ringing(early_media=False):
            if self.call is not call or call.answered:
                return
            call.early_media = call.early_media or bool(early_media)
            if call.ringing != call.early_media:
                call.ringing = call.early_media
                self.control("RINGING", call_id=call.cid, early_media=call.early_media)

        sip, dialog = self.sip, call.dialog
        try:
            # The operator may have hung up before this task first ran: then
            # no INVITE must leave at all.
            if self.call is not call or dialog.get("cancelled"):
                sip.release(dialog)
                return
            await sip.invite(call.target, caller, call.codec, ringing, dialog)
            if self.call is call:
                call.answer()
                if call.ended:
                    return
                self.control("ANSWER", call_id=call.cid)
            else:
                await sip.hangup(dialog)
        except (ValueError, OSError, KeyError, asyncio.TimeoutError) as exc:
            if self.call is call:
                self.control("ERROR", call_id=call.cid, reason=str(exc))
                call.end("FreeSWITCH call failed")

    async def handle(self, msg):
        kind = msg["type"]
        if kind == "PING":
            self.control("PONG", **{k: v for k, v in msg.items() if k != "type"})
        elif kind == "PONG":
            if self.registration_probe:
                nonce, answered = self.registration_probe
                if msg.get("nonce") == nonce and not answered.done():
                    answered.set_result(True)
        elif kind == "REGISTER":
            await self.register(msg.get("control_resume_v1") is True, msg.get("call_control_v1") is True)
        elif not self.registered:
            raise ValueError("REGISTER required")
        elif kind == "SMS_SEND":
            if ((self.gateway.sms_task and not self.gateway.sms_task.done())
                    or time.monotonic() < self.gateway.next_sms_attempt):
                self.control("SMS_RESULT", accepted=False, detail="Please wait before sending another SMS.")
                return
            self.gateway.next_sms_attempt = time.monotonic() + 5
            async def send():
                accepted, detail = await asyncio.to_thread(submit_sms, msg.get("phone"), msg.get("body"))
                if not self.closed:
                    self.control("SMS_RESULT", accepted=accepted, detail=detail)
            self.gateway.sms_task = asyncio.create_task(send())
        elif kind == "INVITE":
            if self.call:
                raise ValueError("operator busy")
            target, caller, cid = number(msg["target_number"]), number(msg["verified_caller_id"]), msg["call_id"]
            if not isinstance(cid, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", cid):
                raise ValueError("invalid call_id")
            if msg.get("ptime_ms", 20) != 20 or msg.get("lanes", 16) != LANES:
                raise ValueError("unsupported media parameters")
            codec = ("PCMU", "PCMA").index(msg.get("codec", "PCMU"))
            redundant = msg.get("redundant_lanes", False)
            if not isinstance(redundant, bool):
                raise ValueError("unsupported media parameters")
            peer = self.gateway.operators.get(target)
            if peer and (peer is self or peer.call or not peer.registered or 0 not in peer.lanes):
                raise ValueError("operator busy")
            if not peer and target not in ("9196", "9197") and not self.sip:
                raise ValueError("target unavailable")
            for member in (self, peer):
                if member and member.record.get("trial"):
                    self.gateway.trials.check(member.ext)
            call = self.call = Call(self, cid, target, codec, peer, redundant, self.gateway.reorder_window_ms)
            if self.call_control:
                # A SIP rejection or a local cancel can finish before provisional ringing.
                self.control("CALL_CREATED", call_id=cid)
            if peer:
                peer.call = call
                peer.control("INVITE", **{k: v for k, v in msg.items() if k not in ("type", "from_extension", "call_token")},
                             from_extension=self.ext)
                self.control("RINGING", call_id=cid, early_media=False)
            elif target in ("9196", "9197"):
                self.control("RINGING", call_id=cid, early_media=False)
                call.answer()
                if call.ended:
                    return
                self.control("ANSWER", call_id=cid)
                if target == "9197":
                    call.task = asyncio.create_task(call.tone())
            else:
                # The dialog is bound to the call before anything is scheduled,
                # so a BYE that follows immediately finds it and cancels it.
                call.dialog = self.sip.dialog_for(target)
                # A pending SIP INVITE must receive its final response even after CANCEL.
                asyncio.create_task(self.external(call, caller))
        else:
            call = self.call
            if not call or msg.get("call_id") != call.cid:
                raise ValueError("unknown call")
            if kind in ("RINGING", "ANSWER") and call.peer is self and not call.answered:
                if kind == "ANSWER":
                    call.answer()
                    if call.ended:
                        return
                    call.owner.control(kind, call_id=call.cid)
                else:
                    call.owner.control(kind, call_id=call.cid, early_media=False)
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
                if self.sip and call.dialog:
                    await self.sip.hangup(call.dialog)
            else:
                raise ValueError("unexpected call control")

    async def close(self):
        if self.closed:
            return
        self.closed = True
        self.resume_token = None
        self.stop_path_probes()
        if self.registration_probe and not self.registration_probe[1].done():
            self.registration_probe[1].set_result(False)
        self.deadline.cancel()
        if self.control_grace is not None:
            self.control_grace.cancel()
            self.control_grace = None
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
    def __init__(self, registry, server_b32, sip_peer=None, sip_domain=None, reorder_window_ms=450, trial_db=None):
        self.sms_task = None
        self.next_sms_attempt = 0.0
        self.trials = TrialLedger(trial_db or (Path(registry).with_name("trial.sqlite3") if registry else None))
        self.registry, self.b32, self.sip_peer, self.sip_domain = registry, server_b32, sip_peer, sip_domain
        self.reorder_window_ms = reorder_window_ms
        self.nonces, self.sessions, self.operators = {}, {}, {}
        self.registering = set()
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
        token = auth.get("resume_token")
        if "resume_token" in auth and (not isinstance(token, str) or not re.fullmatch("[0-9a-f]{64}", token)):
            raise ValueError("invalid resume credential")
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
        if token is not None:
            if (session is None or session.closed or session.expiring or not session.registered or not session.resume_token
                    or not secrets.compare_digest(session.resume_token, token)
                    or (index == 0 and (session.control_grace is None or
                                        asyncio.get_running_loop().time() >= session.control_grace.when()))):
                raise ValueError("session unavailable for resume")
        elif session and session.resume_token:
            raise ValueError("session requires a resume credential")
        if session is None:
            session = self.sessions[sid] = Session(self, sid, ext, record)
        if session.ext != ext or session.closed or session.expiring or session.record != record:
            raise ValueError("session no longer matches the credential")
        prior = session.lanes.get(index)
        if prior is not None:
            if index == 0 or not token or not prior.replaceable:
                raise ValueError("lane or session already in use")
            prior.stop()
        if token is not None and index == 0:
            # Claim before any await: once the signed AUTH has arrived on time,
            # its ACK cannot race a timer closing that same call.
            lane.resume_deadline = session.control_grace.when()
            session.control_grace.cancel()
            session.control_grace = None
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
                auth = json.loads(first[len(prefix):])
                session, index = self.authenticate(auth, lane)
            except (InvalidSignature, KeyError, TypeError, ValueError):
                await transport.write(message(dict(type="ERROR", reason="authentication failed"), prefix))
                return
            ack = dict(type="AUTH_OK", session_id=session.identity, lane_id=index, server_b32=self.b32)
            if index == 0 and "resume_token" in auth:
                ack.update(control_resumed=True, call_state=session.call_state())
            await asyncio.wait_for(transport.write(message(ack, prefix)), 10)
            if index == 0 and "resume_token" in auth:
                if session.closed:
                    return
                lane.resume_deadline = None
                session.stop_path_probes()
                for data_index, existing in session.lanes.items():
                    if data_index != 0:
                        existing.replaceable = True
            elif index:
                session.probe_path(lane)

            async def consume():
                while True:
                    body = await transport.read()
                    if session.closed or session.expiring or session.lanes.get(index) is not lane:
                        return
                    if body[0] == 1 and index == 0:
                        try:
                            msg = json.loads(body[1:])
                            if not isinstance(msg, dict):
                                raise ValueError("control must be an object")
                            if (msg.get("type") == "PONG" and msg.get("purpose") == "control_resume_v1"
                                    and lane.challenge is not None and msg.get("nonce") == lane.challenge):
                                lane.answered.set()
                            if session.call_control and msg.get("type") == "BYE" and "call_token" in msg:
                                await session.scoped_bye(lane, msg)
                            else:
                                await session.handle(msg)
                        except (ValueError, TypeError, KeyError, asyncio.TimeoutError, OSError) as exc:
                            session.control("ERROR", reason=str(exc))
                    elif body[0] == 1:
                        msg = json.loads(body[1:])
                        if not isinstance(msg, dict):
                            raise ValueError("unexpected frame on lane")
                        if msg.get("type") == "PING":
                            lane.put(message(dict(type="PONG", **{k: v for k, v in msg.items() if k != "type"})))
                        elif msg.get("type") == "PONG":
                            session.confirm_path(lane, msg)
                        elif session.call_control and msg.get("type") == "BYE":
                            await session.scoped_bye(lane, msg)
                        else:
                            raise ValueError("unexpected frame on lane")
                    elif body[0] == 2 and len(body) == AUDIO.size + 160:
                        _, stripe, seq, stamp, codec = AUDIO.unpack_from(body)
                        if stripe != index or codec not in (0, 1):
                            raise ValueError("invalid audio lane or codec")
                        # Microphone audio is accepted only for the answered, current call.
                        call = session.call
                        buffer = call.buffers.get(session) if call and call.answered and call.codec == codec else None
                        if buffer:
                            buffer.push(seq, stamp, codec, body[AUDIO.size:])
                    else:
                        raise ValueError("unexpected frame on lane")
            tasks = [asyncio.create_task(consume()), asyncio.create_task(lane.send())]
            if index == 0:
                tasks.append(asyncio.create_task(session.watch_control(lane)))
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except (asyncio.TimeoutError, OSError, ValueError, asyncio.IncompleteReadError):
            pass
        finally:
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            if session:
                await session.detached(index, lane)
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
    parser.add_argument("--trial-db", type=Path, default=Path("/var/lib/i2phone-trials/calls.db"))
    parser.add_argument("--sip-host")
    parser.add_argument("--sip-port", type=int, default=5060)
    parser.add_argument("--sip-domain")
    parser.add_argument("--reorder-window-ms", type=int, default=450,
                        help="how long a missing audio frame is awaited before playout skips it")
    args = parser.parse_args()
    if not re.fullmatch("[a-z2-7]{52}\\.b32\\.i2p", args.server_b32):
        parser.error("invalid --server-b32")
    gateway = Gateway(args.authorized_cards, args.server_b32,
                      (args.sip_host, args.sip_port) if args.sip_host else None,
                      args.sip_domain or args.sip_host, args.reorder_window_ms, args.trial_db)
    async with await asyncio.start_server(gateway.tcp, args.bind, args.port) as tcp:
        async with serve(gateway.ws, args.bind, args.ws_port, compression=None, max_size=65536):
            await tcp.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
