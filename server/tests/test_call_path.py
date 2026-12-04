import asyncio
from contextlib import asynccontextmanager
import json
from types import SimpleNamespace

import pytest

from server import i2phone_server as phone
from server.tests.test_server_16lanes import FakePbx, connect, invite, setup_gateway


@pytest.mark.parametrize("negotiated,available,expected", [
    (True, [0, 2, 5], [2, 5]),
    (True, [0, 2], [2]),
    (True, [0], [0]),
    (True, [2, 5], [2, 5]),
    (False, [0, 2, 5], [0, 2]),
])
def test_gateway_audio_keeps_negotiated_control_stream_available(negotiated, available, expected):
    lanes = {i: phone.Lane(None) for i in available}
    session = SimpleNamespace(lanes=lanes, call_control=negotiated, call=SimpleNamespace(redundant=True))
    phone.Session.audio(session, 0, 0, 0, bytes(160))
    assert [i for i, lane in lanes.items() if lane.audio_queue] == expected
    assert all(lanes[i].audio_queue[0][1] == i for i in expected)


@asynccontextmanager
async def connection(tmp_path, *, negotiate=True):
    pbx = FakePbx()
    pbx.mode = 'ringing'
    async with await asyncio.start_server(pbx.serve, '127.0.0.1', 0) as sip:
        gateway, cards = setup_gateway(tmp_path, sip_peer=sip.sockets[0].getsockname(), sip_domain='pbx')
        async with await asyncio.start_server(gateway.tcp, '127.0.0.1', 0) as server:
            lanes = await connect(server.sockets[0].getsockname(), cards[0], resume={}, call_control=negotiate)
            session = gateway.operators['1001']
            try:
                yield lanes, session, pbx
            finally:
                await asyncio.gather(*(lane.close() for lane in lanes))
                await session.close()
                pbx.rtp.close()


async def receive(lane, kind):
    async with asyncio.timeout(2):
        while True:
            frame = await lane.read()
            if frame[0] == 1:
                msg = json.loads(frame[1:])
                if msg['type'] == kind:
                    return msg


async def answer(lanes, pbx):
    await lanes[0].write(phone.message(invite('4002')))
    ringing = await receive(lanes[0], 'RINGING')
    pbx.final()
    answered = await receive(lanes[0], 'ANSWER')
    assert ringing['call_token'] == answered['call_token']
    return {k: answered[k] for k in ('call_id', 'call_token')}


@pytest.mark.parametrize('ending', ['sip_rejection', 'local_cancel'])
def test_call_identity_is_available_before_any_sip_provisional_response(tmp_path, ending):
    async def run():
        async with connection(tmp_path) as (lanes, session, pbx):
            pbx.mode = 'silent'
            await lanes[0].write(phone.message(invite('4002')))
            created = json.loads((await asyncio.wait_for(lanes[0].read(), 1))[1:])
            assert created['type'] == 'CALL_CREATED' and created['call_id'] == 'test-call'
            assert created['call_token'] == session.call.token
            ref = {k: created[k] for k in ('call_id', 'call_token')}
            await pbx.seen('INVITE', 2)
            if ending == 'sip_rejection':
                pbx.reply(pbx.invites[pbx.last][0], '480 Temporarily Unavailable')
                reason = 'FreeSWITCH call failed'
            else:
                await lanes[4].write(phone.message(dict(type='BYE', **ref)))
                assert (await receive(lanes[4], 'BYE_ACK'))['status'] == 'ended'
                await pbx.seen('CANCEL', call_id=pbx.last)
                reason = 'hangup'
            # No RINGING or ANSWER ever supplied a token. The terminal notice still matches.
            assert await receive(lanes[6], 'BYE') == dict(type='BYE', reason=reason, **ref)
            assert session.call is None and pbx.count('BYE') == 0
    asyncio.run(run())


def test_scoped_media_bye_acknowledges_each_copy_and_cannot_end_a_reused_call_id(tmp_path):
    async def run():
        async with connection(tmp_path) as (lanes, session, pbx):
            first = await answer(lanes, pbx)
            dialog = pbx.last
            bye = phone.message(dict(type='BYE', **first))
            await asyncio.gather(lanes[3].write(bye), lanes[10].write(bye))
            replies = await asyncio.gather(*(receive(lanes[i], 'BYE_ACK') for i in (3, 10)))
            assert {m['status'] for m in replies} == {'ended', 'inactive'}
            assert all({k: m[k] for k in first} == first for m in replies)
            await pbx.seen('BYE', call_id=dialog)
            second = await answer(lanes, pbx)
            assert second['call_id'] == first['call_id'] and second['call_token'] != first['call_token']
            await asyncio.gather(lanes[0].write(bye), lanes[10].write(bye))
            for i in (0, 10):
                assert await receive(lanes[i], 'BYE_ACK') == dict(type='BYE_ACK', status='inactive', **first)
            assert session.call.token == second['call_token'] and pbx.count('BYE') == 1
            await lanes[0].close()
            assert (await receive(lanes[1], 'PING'))['call_token'] == second['call_token']
            await lanes[9].write(phone.message(dict(type='BYE', **second)))
            assert await receive(lanes[9], 'BYE_ACK') == dict(type='BYE_ACK', status='ended', **second)
            await pbx.seen('BYE', call_id=pbx.last)
            assert pbx.count('BYE') == 2 and session.call is None and session.path_timer is None
    asyncio.run(run())


@pytest.mark.parametrize('ending', ['silence', 'remote_bye'])
def test_only_fresh_bidirectional_media_proofs_keep_an_existing_sip_call(tmp_path, monkeypatch, ending):
    monkeypatch.setattr(phone, 'CONTROL_GRACE', .22)
    monkeypatch.setattr(phone, 'CALL_PATH_INTERVAL', .025)

    async def run():
        async with connection(tmp_path) as (lanes, session, pbx):
            ref = await answer(lanes, pbx)
            dialog = pbx.last
            await lanes[0].close()
            loop = asyncio.get_running_loop()
            first_ping = await receive(lanes[6], 'PING')
            original_deadline = session.control_grace.when()
            valid = dict(first_ping, type='PONG')
            # Out-of-order replies from a different lane and wrong purposes/calls cannot renew.
            await lanes[8].write(phone.message(valid))
            for invalid in [dict(valid, purpose='other'), dict(valid, call_token='0'*32), dict(valid, call_id='other')]:
                await lanes[6].write(phone.message(invalid))
            await lanes[6].write(phone.message({'type': 'PING', 'nonce': 'barrier'}))
            assert (await receive(lanes[6], 'PONG'))['nonce'] == 'barrier'
            assert session.control_grace.when() == original_deadline
            start = loop.time()
            seen = set()
            while loop.time() - start < phone.CONTROL_GRACE * 2.25:
                await lanes[6].write(phone.message(valid))
                ack = await receive(lanes[6], 'CALL_PATH_OK')
                assert ack == dict(type='CALL_PATH_OK', nonce=valid['nonce'], **ref)
                assert valid['nonce'] not in seen
                seen.add(valid['nonce'])
                renewed = session.control_grace.when()
                await lanes[6].write(phone.message(valid))
                await lanes[6].write(phone.message({'type': 'PING', 'nonce': 'barrier'}))
                assert (await receive(lanes[6], 'PONG'))['nonce'] == 'barrier'
                assert session.control_grace.when() == renewed
                next_ping = await receive(lanes[6], 'PING')
                valid = dict(next_ping, type='PONG')
            assert session.call.token == ref['call_token'] and pbx.count('BYE') == 0
            if ending == 'remote_bye':
                # Inject the far-end termination through the actual SIP TCP parser.
                h = pbx.invites[dialog][0]
                pbx.writer.write(('BYE sip:phone@localhost SIP/2.0\r\nVia: '+h['Via']+'\r\nFrom: '+h['To']+
                                  ';tag=server\r\nTo: '+h['From']+'\r\nCall-ID: '+dialog+
                                  '\r\nCSeq: 90 BYE\r\nContent-Length: 0\r\n\r\n').encode())
                assert await receive(lanes[6], 'BYE') == dict(type='BYE', reason='FreeSWITCH hung up', **ref)
                assert session.call is None and session.path_timer is None
            else:
                # One-way audio and a replay after the last accepted reply cannot extend grace.
                for seq in range(4):
                    await lanes[6].write(phone.AUDIO.pack(2, 6, seq, seq*160, 0) + b'X'*160)
                    await lanes[6].write(phone.message(dict(valid, nonce=first_ping['nonce'])))
                    await asyncio.sleep(.01)
                assert session.control_grace.when() == renewed
                await pbx.seen('BYE', call_id=dialog)
                assert pbx.count('BYE') == 1 and session.closed
    asyncio.run(run())


def test_unnegotiated_media_control_is_rejected_without_ending_the_current_call(tmp_path):
    async def run():
        async with connection(tmp_path, negotiate=False) as (lanes, session, pbx):
            await lanes[0].write(phone.message(invite('9196')))
            assert 'call_token' not in await receive(lanes[0], 'ANSWER')
            await lanes[2].write(phone.message(dict(type='BYE', call_id='test-call', call_token='0'*32)))
            with pytest.raises(asyncio.IncompleteReadError):
                await asyncio.wait_for(lanes[2].read(), 1)
            assert session.call.answered and not session.closed
    asyncio.run(run())
