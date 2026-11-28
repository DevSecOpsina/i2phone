"""A SIP/TCP user agent for the configured FreeSWITCH peer, with G.711 RTP/UDP."""
import asyncio
from contextlib import suppress
import hashlib
import ipaddress
import re
import secrets
import struct
from urllib.request import parse_http_list, parse_keqv_list

if __package__:
    from .cardgen import number
else:
    from cardgen import number


def verified_header(value):
    return "X-Verified-Caller-ID: " + number(value)


def digest_auth(challenge, user, password, method, uri):
    scheme, params = challenge.split(" ", 1)
    if scheme.lower() != "digest":
        raise ValueError("FreeSWITCH requires unsupported authentication")
    fields = parse_keqv_list(parse_http_list(params))
    algorithm = fields.get("algorithm", "MD5").upper()
    algorithm_name = {"MD5": "md5", "SHA-256": "sha256"}[algorithm]

    def digest(value):
        return hashlib.new(algorithm_name, value.encode()).hexdigest()

    realm, nonce = fields["realm"], fields["nonce"]
    ha1, ha2 = digest(f"{user}:{realm}:{password}"), digest(f"{method}:{uri}")
    items = dict(username=user, realm=realm, nonce=nonce, uri=uri)
    extras = f", algorithm={algorithm}"
    if "qop" in fields:
        if "auth" not in fields["qop"].replace(" ", "").split(","):
            raise ValueError("FreeSWITCH did not offer digest qop=auth")
        cnonce = secrets.token_hex(10)
        response = digest(f"{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2}")
        extras += f', qop=auth, nc=00000001, cnonce="{cnonce}"'
    else:
        response = digest(f"{ha1}:{nonce}:{ha2}")
    if "opaque" in fields:
        items["opaque"] = fields["opaque"]
    items["response"] = response
    return "Digest " + ", ".join(f'{k}="{v}"' for k, v in items.items()) + extras


def parse_sdp_audio(body, payload_type):
    """Return the (IPv4, port) audio endpoint of an SDP answer, or None when it is absent or unusable."""
    try:
        sdp = bytes(body).decode("ascii")
    except UnicodeDecodeError:
        return None
    address = re.search(r"(?m)^c=IN IP4 ([0-9.]+)\s*$", sdp)
    audio = re.search(r"(?m)^m=audio (\d+) RTP/AVP ([0-9 ]+)\s*$", sdp)
    if not address or not audio or str(payload_type) not in audio[2].split():
        return None
    if not 1 <= int(audio[1]) <= 65535 or re.search(r"(?m)^a=inactive\s*$", sdp):
        return None
    try:
        return str(ipaddress.IPv4Address(address[1])), int(audio[1])
    except ValueError:
        return None


class Media(asyncio.DatagramProtocol):
    def __init__(self, codec, receive):
        self.codec = codec
        self.payload_type = (0, 8)[codec]
        self.receive = receive
        self.sock = self.peer = self.first = None
        self.ssrc = secrets.randbits(32)
        self.start_seq = secrets.randbits(16)
        self.start_time = secrets.randbits(32)

    def connection_made(self, transport):
        self.sock = transport

    def datagram_received(self, data, addr):
        if addr != self.peer or len(data) < 12:
            return
        flags, pt, sequence, timestamp, _ = struct.unpack_from("!BBHII", data)
        if flags >> 6 != 2 or pt & 127 != self.payload_type:
            return
        offset = 12 + 4 * (flags & 15)
        if flags & 16:
            if len(data) < offset + 4:
                return
            offset += 4 + 4 * int.from_bytes(data[offset+2:offset+4], "big")
        end = len(data) - (data[-1] if flags & 32 else 0)
        if end - offset != 160:
            return
        if self.first is None:
            self.first = sequence
            self.latest = 0
        # Extend the 16-bit RTP sequence relative to the most recent packet.
        delta = (sequence - self.first - self.latest + 32768) % 65536 - 32768
        index = self.latest + delta
        if index >= 0:
            self.latest = max(index, self.latest)
            self.receive(index & 0xffffffff, timestamp, self.codec, data[offset:end])

    def send(self, sequence, timestamp, payload):
        if self.peer:
            header = struct.pack("!BBHII", 0x80, self.payload_type,
                                 (self.start_seq + sequence) & 65535,
                                 (self.start_time + timestamp) & 0xffffffff, self.ssrc)
            self.sock.sendto(header + payload, self.peer)


class SIP:
    def __init__(self, peer, domain, user, password, on_bye, on_audio):
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", user + domain):
            raise ValueError("invalid SIP username or domain")
        self.peer, self.domain = peer, domain
        self.user, self.password = user, password
        self.on_bye, self.on_audio = on_bye, on_audio
        self.pending = {}
        self.writer = self.reader_task = self.refresh_task = None
        self.dialog = self.media = None
        self.reg = self.identity(f"sip:{user}@{domain}")
        self.seq = 0

    def identity(self, uri):
        return dict(uri=uri, to=f"<{uri}>", tag=secrets.token_hex(8), id=secrets.token_hex(16))

    async def register(self):
        reader, self.writer = await asyncio.wait_for(asyncio.open_connection(*self.peer), 8)
        self.host, port = self.writer.get_extra_info("sockname")[:2]
        self.address = f"{self.host}:{port}"
        self.contact = f"<sip:{self.user}@{self.address};transport=tcp>"
        self.reader_task = asyncio.create_task(self.read_loop(reader))
        self.reg["uri"] = f"sip:{self.domain}"
        await self.transaction("REGISTER", self.reg, ["Expires: 120"])
        self.refresh_task = asyncio.create_task(self.refresh())

    async def refresh(self):
        try:
            while True:
                await asyncio.sleep(60)
                await self.transaction("REGISTER", self.reg, ["Expires: 120"])
        except (ValueError, OSError, asyncio.TimeoutError):
            self.writer.close()

    def send(self, method, dialog, cseq, branch, extra=(), body=b""):
        uri = dialog["uri"]
        headers = [f"{method} {uri} SIP/2.0", f"Via: SIP/2.0/TCP {self.address};branch={branch};rport",
                   "Max-Forwards: 70", f"From: <sip:{self.user}@{self.domain}>;tag={dialog['tag']}",
                   f"To: {dialog['to']}", f"Call-ID: {dialog['id']}", f"CSeq: {cseq} {method}",
                   f"Contact: {self.contact}", *extra, f"Content-Length: {len(body)}"]
        self.writer.write(("\r\n".join(headers) + "\r\n\r\n").encode() + body)

    async def read_loop(self, reader):
        try:
            while True:
                raw = await reader.readuntil(b"\r\n\r\n")
                lines = raw.decode("latin1").strip().split("\r\n")
                if not lines[0]:
                    continue
                headers = {}
                for line in lines[1:]:
                    name, value = line.split(":", 1)
                    headers[name.lower()] = value.strip()
                size = int(headers.get("content-length", 0))
                if not 0 <= size <= 65536:
                    raise ValueError("SIP body too large")
                body = await reader.readexactly(size)
                if lines[0].startswith("SIP/2.0 "):
                    queue = self.pending.get((headers["call-id"], headers["cseq"]))
                    if queue:
                        queue.put_nowait((int(lines[0].split()[1]), headers, body))
                    continue
                method = lines[0].split()[0]
                if method == "ACK":
                    continue
                dialog = self.dialog
                match = dialog and headers["call-id"] == dialog["id"]
                status = "200 OK" if method in ("OPTIONS", "NOTIFY") or (match and method == "BYE") else "481 Call Does Not Exist"
                response = [f"SIP/2.0 {status}"] + [f"{h}: {headers[h.lower()]}" for h in
                                                    ("Via", "From", "To", "Call-ID", "CSeq")]
                self.writer.write(("\r\n".join(response) + "\r\nContent-Length: 0\r\n\r\n").encode())
                if method == "BYE" and match:
                    self.release(dialog)
                    self.on_bye(dialog)
        except (OSError, ValueError, KeyError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            for queue in self.pending.values():
                queue.put_nowait((503, {}, b""))
            dialog = self.dialog
            if dialog:
                self.release(dialog)
                self.on_bye(dialog)

    async def transaction(self, method, dialog, extra=(), body=b"", provisional=None):
        auth = []
        for attempt in range(2):
            self.seq += 1
            seq = self.seq
            branch = "z9hG4bK" + secrets.token_hex(10)
            key = dialog["id"], f"{seq} {method}"
            queue = self.pending[key] = asyncio.Queue()
            if method == "INVITE":
                dialog.update(invite_seq=seq, branch=branch)
            try:
                self.send(method, dialog, seq, branch, [*extra, *auth], body)
                while True:
                    status, headers, data = await asyncio.wait_for(queue.get(), 90 if method == "INVITE" else 10)
                    if status >= 200:
                        break
                    if provisional and status > 100:
                        provisional(status, headers, data)
            finally:
                self.pending.pop(key, None)
            if method == "INVITE" and "to" in headers:
                ack = dict(dialog, to=headers["to"])
                if 200 <= status < 300:
                    contact = re.search(r"<([^>]+)>", headers.get("contact", ""))
                    if contact:
                        ack["uri"] = contact[1]
                    dialog.update(to=ack["to"], uri=ack["uri"], answered=True)
                    branch = "z9hG4bK" + secrets.token_hex(10)
                self.send("ACK", ack, seq, branch)
            if status in (401, 407) and not attempt:
                if method == "INVITE" and dialog.get("cancelled"):
                    # Cancelled before the authenticated INVITE was sent.
                    raise ValueError("call ended")
                proxy = status == 407
                challenge = headers["proxy-authenticate" if proxy else "www-authenticate"]
                value = digest_auth(challenge, self.user, self.password, method, dialog["uri"])
                auth = [("Proxy-Authorization: " if proxy else "Authorization: ") + value]
                continue
            if not 200 <= status < 300:
                raise ValueError(f"FreeSWITCH {method} returned {status}")
            return data

    def dialog_for(self, target):
        """Create the dialog of an outbound call. It becomes current when invite() starts."""
        return self.identity(f"sip:{number(target)}@{self.domain}")

    async def invite(self, target, caller, codec, on_ringing, dialog=None):
        """Place a call. on_ringing(early_media=bool) reports 180/183; returns the answered dialog."""
        dialog = dialog or self.dialog_for(target)
        if dialog.get("cancelled") or dialog.get("released"):
            # Hung up before the INVITE was built: nothing is sent.
            self.release(dialog)
            raise ValueError("call ended")
        self.dialog = dialog

        def deliver(*frame):
            # Only the media of the current, live dialog may reach the caller.
            if self.media is media and self.dialog is dialog and not dialog.get("cancelled"):
                self.on_audio(*frame)

        media = self.media = dialog["media"] = Media(codec, deliver)
        pt = media.payload_type
        try:
            sock, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: media, local_addr=(self.host, 0))
            if dialog.get("cancelled"):
                raise ValueError("call ended")
            port = sock.get_extra_info("sockname")[1]
            encoding = ("PCMU", "PCMA")[codec]
            sid = secrets.randbits(32)
            offer = (f"v=0\r\no=- {sid} 1 IN IP4 {self.host}\r\ns=i2phone\r\nc=IN IP4 {self.host}\r\nt=0 0\r\n"
                     f"m=audio {port} RTP/AVP {pt}\r\na=rtpmap:{pt} {encoding}/8000\r\na=ptime:20\r\na=sendrecv\r\n")

            def provisional(status, headers, body):
                if status not in (180, 183) or dialog.get("cancelled") or dialog.get("released"):
                    return
                # Early media: accept RTP from the announced endpoint before the
                # answer. A later SDP that disables audio withdraws it.
                if body:
                    media.peer = parse_sdp_audio(body, pt)
                on_ringing(early_media=media.peer is not None)

            answer = await self.transaction("INVITE", dialog, [verified_header(caller), "Content-Type: application/sdp"],
                                            offer.encode(), provisional)
            if dialog.get("cancelled") or dialog.get("released"):
                # A 200 crossed the CANCEL: the confirmed dialog needs exactly one BYE.
                await self.hangup(dialog)
                raise ValueError("call ended")
            # A final answer may omit the SDP that a 183 already carried. An SDP
            # that is present is authoritative: if it disables audio (port 0,
            # a=inactive, another payload type) the call fails instead of
            # being answered on the stale early-media endpoint.
            if answer:
                media.peer = parse_sdp_audio(answer, pt)
            if media.peer is None:
                await self.hangup(dialog)
                raise ValueError("unsupported FreeSWITCH SDP")
            return dialog
        finally:
            if not dialog.get("answered"):
                self.release(dialog)

    async def dtmf(self, digit):
        dialog = self.dialog
        if dialog and dialog.get("answered") and not dialog.get("released"):
            await self.transaction("INFO", dialog, ["Content-Type: application/dtmf-relay"],
                                   f"Signal={digit}\r\nDuration=160\r\n".encode())

    def detach_media(self, dialog):
        """Stop the RTP of one dialog at once: no peer, no socket, no current media."""
        media = dialog.get("media")
        if media:
            media.peer = None
            if media.sock:
                media.sock.close()
            if self.media is media:
                self.media = None

    def release(self, dialog=None):
        """Close the media of one dialog. Another call that started meanwhile is left alone."""
        dialog = self.dialog if dialog is None else dialog
        if dialog is None:
            return
        self.detach_media(dialog)
        dialog["released"] = True
        if self.dialog is dialog:
            self.dialog = None

    async def hangup(self, dialog=None):
        dialog = self.dialog if dialog is None else dialog
        if not dialog or dialog.get("released"):
            return
        if not dialog.get("answered"):
            # invite() releases the dialog when the final response arrives. Its
            # media is detached now, so RTP that keeps coming is discarded.
            if not dialog.get("cancelled"):
                dialog["cancelled"] = True
                self.detach_media(dialog)
                if "invite_seq" in dialog:
                    self.send("CANCEL", dialog, dialog["invite_seq"], dialog["branch"])
            return
        if dialog.get("bye_sent"):
            return
        dialog["bye_sent"] = True
        try:
            await self.transaction("BYE", dialog)
        finally:
            self.release(dialog)

    async def close(self):
        if self.refresh_task:
            self.refresh_task.cancel()
        if self.writer:
            with suppress(Exception):
                await self.hangup()
                if self.reader_task and not self.reader_task.done():
                    await asyncio.wait_for(self.transaction("REGISTER", self.reg, ["Expires: 0"]), 2)
            self.writer.close()
        if self.reader_task:
            self.reader_task.cancel()
        self.release()
