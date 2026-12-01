import asyncio
import base64
import hashlib
from unittest.mock import AsyncMock

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server import cardgen, i2phone_server as phone
from server.trial import LABEL, TrialLedger, publish_invite
from server.tests.card_fixtures import credential


def test_trial_issue_private_sip_and_reimport(tmp_path):
    card = credential('1002')
    code = tmp_path / 'trial.txt'
    public = tmp_path / 'public'
    publish_invite(card, 'phone.example', public, code)
    first = code.read_text()
    publish_invite(card, 'phone.example', public, code)
    assert code.read_text() == first
    key = base64.urlsafe_b64decode(first.strip().split(':')[1] + '==')
    payload = (public / hashlib.sha256(LABEL + key).hexdigest()).read_bytes()
    opened = cardgen.parse_card(AESGCM(key).decrypt(payload[:12], payload[12:], LABEL).decode())
    assert opened == dict(card, sip_password='gateway-managed')


def test_trial_expiry_tears_down_sip_and_disables_after_third_answer(tmp_path, monkeypatch):
    async def run():
        monkeypatch.setattr(phone, 'DURATION', .03)
        gateway = phone.Gateway(tmp_path / 'registry', 'server')
        session = phone.Session(gateway, 'session', '1002', {'trial': True})
        session.registered = True
        session.sip = AsyncMock()
        gateway.operators[session.ext] = session
        def new_call():
            call = phone.Call(session, 'id', '555123', 0, None)
            session.call = call
            call.dialog = {'id': 'test'}
            return call
        new_call().end('not answered')
        for _ in range(2):
            call = new_call()
            call.answer()
            call.answer()
            call.end()
        call = new_call()
        call.answer()
        await asyncio.sleep(.1)
        assert call.ended and session.closed
        session.sip.hangup.assert_awaited_once_with(call.dialog)
        with pytest.raises(ValueError, match='Trial finished'):
            TrialLedger(tmp_path / 'trial.sqlite3').check('1002')
        with pytest.raises(ValueError, match='Trial finished'):
            gateway.trials.charge(['1001', '1002'])
        for _ in range(3):
            gateway.trials.charge(['1001'])
    asyncio.run(run())


def test_public_handset_export_has_only_an_i2p_service_address():
    original = credential('1006')
    export = cardgen.public_bootstrap_card(original)
    assert export == {**{k: v for k, v in original.items() if k not in cardgen.BOOTSTRAP_FIELDS},
                      'bootstrap_mode': 'public', 'sip_password': 'gateway-managed'}
    assert cardgen.parse_card(cardgen.card_text(export, sealed=True)) == export
    with pytest.raises(ValueError):
        cardgen.validate(dict(export, forwarder_url=original['forwarder_url']))
