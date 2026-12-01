import asyncio
import json

import pytest

from server import i2phone_server as phone


class LaneStub:
    def __init__(self):
        self.frames = asyncio.Queue()

    def put(self, body):
        self.frames.put_nowait(json.loads(body[1:]))

    def stop(self):
        pass


def test_registration_conflict_probes_idle_owner_and_preserves_calls(monkeypatch):
    async def run():
        monkeypatch.setattr(phone, 'REGISTRATION_PROBE_TIMEOUT', .08)
        gateway = phone.Gateway(None, 'test')
        def session(identity):
            result = phone.Session(gateway, identity, '1001', {})
            result.lanes = {i: LaneStub() for i in range(phone.LANES)}
            return result

        old, new = session('old'), session('new')
        await old.register()
        assert (await old.lanes[0].frames.get())['type'] == 'REGISTERED'
        old.call = object()
        with pytest.raises(ValueError, match='already registered'):
            await new.register()
        assert old.lanes[0].frames.empty()
        old.call = None

        pending = asyncio.create_task(new.register())
        probe = await old.lanes[0].frames.get()
        assert probe['type'] == 'PING'
        await old.handle({'type': 'PONG', 'nonce': probe['nonce']})
        with pytest.raises(ValueError, match='already registered'):
            await pending
        assert gateway.operators['1001'] is old

        await new.register()
        assert old.closed and gateway.operators['1001'] is new
        await new.close()
    asyncio.run(run())
