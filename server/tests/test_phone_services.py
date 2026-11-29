import asyncio
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from urllib.parse import parse_qs
from uuid import uuid4

import pytest

from server import free_sms
from server.i2phone_server import Session


def test_cdr_replay_rate_snapshot_and_other_legs(tmp_path):
    spool = tmp_path / "cdr"
    spool.mkdir()
    command = [sys.executable, str(Path(__file__).resolve().parents[1] / "billing.py"),
               "--db", str(tmp_path / "ledger.db")]
    def import_call(direction="inbound", **changes):
        fields = dict(i2phone_provider_call="true", billsec="61", sip_auth_username="i2phone-1001",
                      i2phone_units_per_minute="120", uuid=str(uuid4()))
        fields.update(changes)
        (spool / "leg.cdr.json").write_text(json.dumps(
            dict(channel_data=dict(direction=direction), variables=fields)))
        subprocess.run([*command, "--spool", str(spool)], check=True)
        assert not list(spool.iterdir())

    uuid = str(uuid4())
    import_call(uuid=uuid)
    import_call(uuid=uuid, i2phone_units_per_minute="300")
    import_call(billsec="0")
    import_call(direction="outbound")
    import_call(i2phone_provider_call="false")
    import_call(sip_auth_username="external")
    import_call(sip_auth_username="i2phone-1002", billsec="30", i2phone_units_per_minute="1")
    assert subprocess.check_output(command, text=True).splitlines()[1:] == [
        "i2phone-1001\t1\t61\t-122.0000", "i2phone-1002\t1\t30\t-0.5000"]


def test_sms_uses_free_key_and_reports_refusal(monkeypatch):
    replies = iter([b'{"success": true}', b'{"success":false,"error":"Out of quota"}'])
    def provider(url, data, timeout):
        assert url == "https://textbelt.com/text"
        assert parse_qs(data.decode()) == dict(phone=["+12025550123"], key=["textbelt"],
                                               sender=["i2phone"], message=["Привет"])
        return BytesIO(next(replies))
    monkeypatch.setattr(free_sms, "urlopen", provider)

    async def inline(func, *args):
        return func(*args)
    monkeypatch.setattr(asyncio, "to_thread", inline)

    async def run():
        results = []
        gateway = SimpleNamespace(sms_task=None, next_sms_attempt=0)
        session = Session(gateway, "test", "1001", {})
        session.control = lambda kind, **fields: results.append((kind, fields))
        msg = dict(type="SMS_SEND", phone="+12025550123", body="Привет")
        with pytest.raises(ValueError, match="REGISTER required"):
            await session.handle(msg)
        session.registered = True
        for _ in range(2):
            gateway.next_sms_attempt = 0
            await session.handle(msg)
            await gateway.sms_task
        assert results == [("SMS_RESULT", dict(accepted=True, detail="Accepted by Textbelt.")),
                           ("SMS_RESULT", dict(accepted=False, detail="Out of quota"))]
        session.deadline.cancel()
    assert free_sms.submit("not a number", "a")[0] is False
    asyncio.run(run())
