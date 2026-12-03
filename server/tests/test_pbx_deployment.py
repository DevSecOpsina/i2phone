import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest

from server import cardgen
from server.tests.card_fixtures import B32, DEST, credential


def load_configure_pbx():
    deploy = Path(__file__).resolve().parents[1] / "deploy"
    sys.path[:0] = [str(deploy), str(deploy.parent)]
    try:
        spec = importlib.util.spec_from_file_location("configure_pbx_under_test", deploy / "configure_pbx.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        del sys.path[:2]


def test_default_password_removal_is_structural_and_never_takes_a_neighbouring_condition():
    strip = load_configure_pbx().strip_default_password_condition
    bridge = ('      <condition field="destination_number" expression="^0(\\d+)$" data-note="a > b">\n'
              '        <action application="bridge" data="sofia/gateway/provider/$1"/>\n'
              '      </condition>\n')
    head = '<include>\n  <context name="default">\n    <!-- kept -->\n    <extension name="global" continue="true">\n'
    tail = '    </extension>\n  </context>\n</include>\n'
    for stock in ('      <condition field="${default_password}" expression="^1234$"/>\n',
                  '      <condition expression="^1234$" break="never" field="${default_password}" />\n',
                  '\t<condition field=\'${default_password}\' expression=\'^1234$\'></condition>\r\n',
                  '      <condition field="${default_password}" expression="^1234$" break="never">\n'
                  '        <action application="log" data="CRIT change it > now"/>\n'
                  '        <action application="sleep" data="10000"/>\n'
                  '      </condition>\n'):
        # Before, after, and between unrelated conditions: only the stock element goes.
        for document in (head + stock + bridge + tail, head + bridge + stock + tail, head + bridge + stock + bridge + tail):
            cleaned, changed = strip(document)
            assert changed and cleaned == document.replace(stock, ""), stock
            assert cleaned.count('application="bridge" data="sofia/gateway/provider/$1"') == document.count("bridge")
            assert strip(cleaned) == (cleaned, False)
    untouched = head + bridge + tail
    assert strip(untouched) == (untouched, False)
    # A mention in a comment or in another attribute is not a condition on the password.
    decoy = head + '      <!-- <condition field="${default_password}" expression="^1234$"/> -->\n' \
        + '      <condition field="${call_debug}" expression="${default_password}"/>\n' + bridge + tail
    assert strip(decoy) == (decoy, False)
    for refused in (
            head + '      <condition field="${default_password}" expression="^secret$"/>\n' + tail,
            head + '      <condition field="${default_password}" expression="^1234$">\n'
                   '        <action application="bridge" data="sofia/gateway/provider/$1"/>\n      </condition>\n' + tail,
            head + '      <condition field="${default_password}" expression="^1234$"/>\n' * 2 + tail,
            head + '      <condition field="${default_password}" expression="^1234$">\n' + tail):
        with pytest.raises(ValueError):
            strip(refused)


def test_default_password_condition_is_removed_without_touching_the_provider_dialplan(tmp_path):
    pbx = load_configure_pbx()
    stock = """<include>
  <context name="default">
    <!-- stock comment that must survive -->
    <extension name="global" continue="true">
      <condition field="${call_debug}" expression="^true$" break="never">
        <action application="info"/>
      </condition>

      <condition field="${default_password}" expression="^1234$" break="never">
        <action application="log" data="CRIT WARNING"/>
        <action application="sleep" data="10000"/>
      </condition>
      <condition field="${rtp_has_crypto}" expression="^(AES)$" break="never">
        <action application="set" data="rtp_secure_media=true"/>
      </condition>
    </extension>
  </context>
</include>
"""
    provider = '<include><extension name="outbound_provider"><condition field="destination_number" expression="^0(\\d+)$">' \
               '<action application="bridge" data="sofia/gateway/provider/$1"/></condition></extension></include>\n'
    conf = tmp_path / "conf"
    (conf / "dialplan/default").mkdir(parents=True)
    dialplan, trunk, log = conf / "dialplan/default.xml", conf / "dialplan/default/01_outbound_provider.xml", tmp_path / "freeswitch.log"
    dialplan.write_text(stock)
    trunk.write_text(provider)
    log.write_text("log\n")
    log.chmod(0o644)

    class Console:
        def __init__(self, state="REGED", status="UP"):
            self.commands, self.state, self.status = [], state, status

        def api(self, command):
            self.commands.append(command)
            return "+OK [Success]" if command == "reloadxml" else f"Name    \tprovider\nState   \t{self.state}\nStatus  \t{self.status}\n"

    # A trunk that is down after the reload rolls the dialplan back.
    down = Console(status="DOWN")
    with pytest.raises(RuntimeError):
        pbx.harden_logging(down, conf=conf, backups=tmp_path, log=log)
    assert dialplan.read_text() == stock and down.commands == ["reloadxml", "sofia status gateway provider", "reloadxml"]

    esl = Console()
    pbx.harden_logging(esl, conf=conf, backups=tmp_path, log=log)
    cleaned = dialplan.read_text()
    assert "default_password" not in cleaned and "sleep" not in cleaned
    assert cleaned == stock.replace(stock[stock.index('      <condition field="${default_password}"'):
                                          stock.index('      <condition field="${rtp_has_crypto}"')], "")
    assert "stock comment that must survive" in cleaned and "${call_debug}" in cleaned and "${rtp_has_crypto}" in cleaned
    assert (tmp_path / "default.xml.original").read_text() == stock
    assert esl.commands == ["reloadxml", "sofia status gateway provider"]
    assert trunk.read_text() == provider
    assert log.stat().st_mode & 0o777 == 0o640
    # Idempotent: nothing left to remove, nothing reloaded.
    again = Console()
    pbx.harden_logging(again, conf=conf, backups=tmp_path, log=log)
    assert again.commands == [] and dialplan.read_text() == cleaned
    assert pbx.strip_default_password_condition(cleaned) == (cleaned, False)
    with pytest.raises(ValueError):
        pbx.strip_default_password_condition(stock.replace("^1234$", "^secret$"))


def test_install_script_fails_on_a_broken_install_and_checks_every_unit_on_its_own(tmp_path):
    script = (Path(__file__).resolve().parents[1] / "deploy/install.sh").read_text()
    assert script.splitlines()[1] == "set -euo pipefail"
    assert not re.search(r"(?m)^[^#\n]*\binstall\b[^\n]*(&&|\|\|)", script), "install exit status must not be masked"
    assert not re.search(r"is-active(?! --quiet \"\$unit\")", script), "units are verified one at a time"
    assert script.index("systemctl reset-failed i2phone-forwarder") < script.index("systemctl restart i2phone-server i2phone-forwarder") \
        < script.index("\nsleep 1\n") < script.index("for unit in")

    def run(block, stubs, cwd):
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + stubs + "\n" + block + "\necho reached-the-end"],
                              cwd=cwd, capture_output=True, text=True)

    # The forwarder swap, exactly as written in the script.
    swap = re.search(r"(?m)^    if \[\[ -f i2phone-forwarder\.new \]\]; then\n(?:.*\n)*?    fi\n", script)[0]
    (tmp_path / "i2phone-forwarder.new").write_text("new")
    failed = run(swap, "install() { return 1; }", tmp_path)
    assert failed.returncode != 0 and "reached-the-end" not in failed.stdout
    assert (tmp_path / "i2phone-forwarder.new").exists(), "the new binary is kept when install fails"
    worked = run(swap, 'install() { cp "${@: -2:1}" "${@: -1}"; chmod 755 "${@: -1}"; }', tmp_path)
    assert worked.returncode == 0 and "reached-the-end" in worked.stdout
    assert not (tmp_path / "i2phone-forwarder.new").exists()
    assert (tmp_path / "i2phone-forwarder").stat().st_mode & 0o777 == 0o755

    # The health check, exactly as written in the script.
    check = re.search(r"(?m)^for unit in .*; do\n(?:.*\n)*?done\n", script)[0]
    units = "freeswitch i2phone-i2pd i2phone-server i2phone-forwarder nginx"
    assert 'for unit in "${health_units[@]}"; do' in check
    assert 'health_units=(freeswitch i2phone-i2pd i2phone-server)' in script
    assert 'health_units+=(i2phone-forwarder nginx)' in script
    check = f'health_units=({units})\n' + check
    for down in units.split():
        stub = f'systemctl() {{ [[ "$1 $2" == "is-active --quiet" && "$3" != "{down}" ]]; }}'
        result = run(check, stub, tmp_path)
        assert result.returncode == 1 and result.stderr.strip() == f"service not active: {down}"
        assert "reached-the-end" not in result.stdout
    healthy = run(check, "systemctl() { return 0; }", tmp_path)
    assert healthy.returncode == 0 and "reached-the-end" in healthy.stdout


def test_default_password_guard_is_removed_only_from_the_global_extension_of_the_default_context():
    strip = load_configure_pbx().strip_default_password_condition
    guard = '      <condition field="${default_password}" expression="^1234$" break="never">\n' \
            '        <action application="log" data="CRIT change it"/>\n      </condition>\n'
    custom = '      <condition field="${default_password}" expression="^(?!1234$).+$">\n' \
             '        <action application="bridge" data="sofia/gateway/provider/$1"/>\n      </condition>\n'

    def document(default_global="", default_route="", public_global="", outside=""):
        return ('<include>\n' + outside
                + '  <context name="default">\n'
                + '    <extension name="global" continue="true">\n' + default_global + '    </extension>\n'
                + '    <extension name="custom_route">\n' + default_route + '    </extension>\n'
                + '  </context>\n'
                + '  <context name="public">\n'
                + '    <extension name="global">\n' + public_global + '    </extension>\n'
                + '  </context>\n</include>\n')

    # The stock guard is already gone; custom routes that test the same field stay as they are.
    for kept in (document(default_route=custom), document(default_route=guard), document(public_global=guard),
                 document(public_global=custom, default_route=custom),
                 document(outside='  <extension name="global">\n' + guard + '  </extension>\n')):
        assert strip(kept) == (kept, False)
    # With the stock guard present, only it is removed, even next to look-alikes.
    crowded = document(default_global=guard, default_route=custom + guard, public_global=guard)
    cleaned, changed = strip(crowded)
    assert changed and cleaned == document(default_route=custom + guard, public_global=guard)
    assert cleaned.count("${default_password}") == 3 and cleaned.count("sofia/gateway/provider/$1") == 1
    # A guard nested deeper than a direct child of the global extension is not the stock one.
    nested = document(default_global='      <condition field="destination_number" expression="^1$">\n'
                      + guard + '      </condition>\n')
    assert strip(nested) == (nested, False)
    # Inside the scope an unexpected variant is still refused rather than guessed at.
    with pytest.raises(ValueError):
        strip(document(default_global=custom))


def test_pin_encrypted_cards_migrate_to_sealed_cards_with_the_same_keys(tmp_path):
    reg, path = tmp_path / "authorized-cards.json", tmp_path / "usercard-1001.txt"
    original = cardgen.provision(reg, path, credential("1001"), "i2phone-1001", pin="old-pin")
    pinned = path.read_text()
    assert cardgen.card_requires_pin(pinned)
    registry_before = reg.read_text()

    # A new deployment issues a fresh candidate; the existing identity must win.
    candidate = credential("1001")
    assert candidate["client_ed25519_seed_hex"] != original["client_ed25519_seed_hex"]
    with pytest.raises(ValueError):                       # the old file cannot be opened without its PIN
        cardgen.provision(reg, path, candidate, "i2phone-1001", sealed=True)
    assert path.read_text() == pinned
    migrated = cardgen.provision(reg, path, candidate, "i2phone-1001", pin="old-pin", sealed=True)
    sealed = path.read_text()
    assert migrated == original
    for key in ("client_ed25519_seed_hex", "client_ed25519_pubkey_hex", "sip_password", "card_id", "server_b32"):
        assert migrated[key] == original[key], key
    assert reg.read_text() == registry_before
    # The file now opens with nothing but itself, and still shows no secrets.
    assert cardgen.card_requires_pin(sealed) is False
    assert sealed.splitlines() == [sealed.strip()] and sealed.startswith("I2CARD2-")
    code = sealed.strip()
    assert base64.urlsafe_b64decode(code[len("I2CARD2-"):] + "==")[8] == 0x00     # mode byte: sealed
    assert cardgen.parse_card(sealed) == original and cardgen.parse_card(code) == original
    for secret in ("example.test", B32, original["sip_password"], original["client_ed25519_seed_hex"],
                   original["forwarder_capability"], DEST[:40]):
        assert secret not in sealed
    assert path.stat().st_mode & 0o077 == 0
    # Running again changes nothing, with or without the obsolete PIN.
    for pin in ("old-pin", None):
        assert cardgen.provision(reg, path, credential("1001"), "i2phone-1001", pin=pin, sealed=True) == original
        assert path.read_text() == sealed
    # Endpoint changes of a later deployment are still applied to a sealed card.
    moved = cardgen.generate("1001", DEST, "wss://203-0-113-10.sslip.io/stream", "B" * 43,
                             "https://203-0-113-10.sslip.io/snapshot.tar.gz", "1" * 64)
    updated = cardgen.provision(reg, path, moved, "i2phone-1001", sealed=True)
    assert updated["forwarder_url"] == "wss://203-0-113-10.sslip.io/stream"
    assert updated["client_ed25519_seed_hex"] == original["client_ed25519_seed_hex"]
    assert cardgen.card_requires_pin(path.read_text()) is False


def test_pbx_provisioning_issues_sealed_cards_and_retires_the_pin_file(tmp_path):
    pbx = load_configure_pbx()
    cards, reg = tmp_path / "cards", tmp_path / "authorized-cards.json"
    cards.mkdir()
    # Migration: an earlier deployment left a PIN-encrypted card and its PIN file.
    original = cardgen.provision(reg, cards / "usercard-1001.txt", credential("1001"), "i2phone-1001", pin="legacy-pin")
    (cards / "usercard-1001.pin").write_text("legacy-pin\n")
    migrated = pbx.provision_sealed(reg, cards, "1001", credential("1001"), "i2phone-1001")
    assert migrated == original and not (cards / "usercard-1001.pin").exists()
    assert cardgen.parse_card((cards / "usercard-1001.txt").read_text()) == original
    # Fresh issue: sealed from the start, and no PIN file is ever created.
    fresh = pbx.provision_sealed(reg, cards, "1002", credential("1002"), "i2phone-1002")
    assert cardgen.parse_card((cards / "usercard-1002.txt").read_text()) == fresh
    assert sorted(item.name for item in cards.iterdir()) == ["usercard-1001.txt", "usercard-1002.txt"]
    assert json.loads(reg.read_text())["1002"]["sip_user"] == "i2phone-1002"
    # The deployment helper fetches and inspects cards without any PIN.
    deploy = (Path(__file__).resolve().parents[1] / "deploy_pbx.sh").read_text()
    assert "--pin" not in deploy and "pinfile" not in deploy
    assert not re.search(r"scp[^\n]*\.pin", deploy), "PIN files are never fetched"
    assert 'python3 "$base/cardgen.py" inspect "$staging/$cardfile"\n' in deploy
    # Only the PIN file of a managed extension is removed, inside the per-extension loop.
    assert '    rm -f "$base/sample-cards/usercard-$extension.pin"\n' in deploy
    assert not re.search(r'rm [^\n]*\*', deploy), "no wildcard removal in sample-cards"
    loop = deploy[deploy.index("for extension in {1001..1010}; do"):]
    assert loop.index('usercard-$extension.pin') < loop.index("\ndone")
    assert ".pin" not in "".join(line for line in Path(pbx.__file__).read_text().splitlines()
                                 if "write_config" in line)


def test_default_password_guard_in_a_context_nested_inside_default_is_not_the_stock_guard():
    strip = load_configure_pbx().strip_default_password_condition
    guard = '        <condition field="${default_password}" expression="^1234$" break="never">\n' \
            '          <action application="log" data="CRIT change it"/>\n        </condition>\n'

    def document(stock="", nested="", grouped=""):
        return ('<include>\n  <context name="default">\n'
                '    <extension name="global" continue="true">\n' + stock + '    </extension>\n'
                # A context nested in "default" has "default" among its ancestors only.
                '    <context name="tenant">\n      <extension name="global">\n' + nested + '      </extension>\n    </context>\n'
                # So does an extension wrapped in another element.
                '    <X-PRE-PROCESS-GROUP>\n      <extension name="global">\n' + grouped + '      </extension>\n    </X-PRE-PROCESS-GROUP>\n'
                '  </context>\n</include>\n')

    for kept in (document(nested=guard), document(grouped=guard), document(nested=guard, grouped=guard)):
        assert strip(kept) == (kept, False)
    # An unexpected variant outside the scope is ignored, not refused.
    odd = document(nested=guard.replace("^1234$", "^secret$"))
    assert strip(odd) == (odd, False)
    # The real stock guard is still removed, and the nested look-alikes survive it.
    cleaned, changed = strip(document(stock=guard, nested=guard, grouped=guard))
    assert changed and cleaned == document(nested=guard, grouped=guard)
    assert cleaned.count("${default_password}") == 2


def test_update_outbound_dialplan_routes_international_and_trunk_numbers():
    import xml.etree.ElementTree as ET
    pbx = load_configure_pbx()
    existing = """<include>
  <extension name="i2phone_default_caller" continue="true">
    <condition field="destination_number" expression="^0(\\d+)$">
      <action application="set" data="effective_caller_id_number=4930000000" />
      <action application="set" data="effective_caller_id_name=4930000000" />
    </condition>
  </extension>
  <extension name="i2phone_verified_caller" continue="true">
    <condition field="${sip_network_ip}" expression="^(?:127\\.0\\.0\\.1|203\\.0\\.113\\.10)$" />
    <condition field="${sip_auth_username}" expression="^i2phone-[0-9]+$" />
    <condition field="${sip_h_X-Verified-Caller-ID}" expression="^\\+?([0-9]{1,20})$">
      <action application="set" data="effective_caller_id_number=$1" />
      <action application="set" data="effective_caller_id_name=$1" />
    </condition>
  </extension>
  <extension name="outbound_provider">
    <condition field="destination_number" expression="^0(\\d+)$">
      <action application="set" data="hangup_after_bridge=true" />
      <action application="bridge" data="sofia/gateway/provider/$1" />
    </condition>
  </extension>
</include>
"""
    updated, changed = pbx.update_outbound_dialplan(existing, "203.0.113.10", "4930000000")
    assert changed is True
    assert pbx.update_outbound_dialplan(updated, "203.0.113.10", "4930000000")[1] is False

    tree = ET.fromstring(updated)
    expr = tree.find("./extension[@name='outbound_provider']/condition[@field='destination_number']").get("expression")
    assert expr == pbx.OUTBOUND_EXPR
    for dialled in ("+4930263000", "004930263000", "04930263000", "4930263000"):
        m = re.fullmatch(expr, dialled)
        assert m is not None and m[1] == "4930263000", dialled
    for local in ("9196", "1001", "5000"):
        assert re.fullmatch(expr, local) is None, local


def test_card_caller_id_follows_provider_defaults_and_refreshes_existing_cards(tmp_path):
    pbx = load_configure_pbx()
    def route(name, value):
        return (f'<extension name="{name}"><condition field="destination_number">'
                f'<action application="set" data="effective_caller_id_number={value}"/>'
                '</condition></extension>')

    de = '493023125000'
    original = route('outbound_provider', de)
    upgraded = route('i2phone_default_caller', '00' + de) + route('i2phone_verified_caller', '$1')
    for routes in (original, upgraded + route('outbound_provider', '12025550100')):
        xml = '<include>' + routes + '</include>'
        assert pbx.card_caller_id(xml) == '+' + de
        assert pbx.card_caller_id(xml, ' +12025550100 ') == '+12025550100'
    for non_german in ('+12025550100', '12025550100', '0301234'):
        assert pbx.card_caller_id('<include>' + route('outbound_provider', non_german) + '</include>') == non_german
    assert pbx.card_caller_id('<include/>', de) == '+' + de
    for routes in ('', route('unrelated', de), route('outbound_provider', '$1'),
                   route('outbound_provider', de).replace('</condition>', '<action application="set" '
                         'data="effective_caller_id_number=12025550100"/></condition>')):
        with pytest.raises(ValueError):
            pbx.card_caller_id('<include>' + routes + '</include>')

    path = tmp_path / 'usercard-1001.txt'
    reg = tmp_path / 'authorized-cards.json'
    old = cardgen.provision(reg, path, credential('1001'), 'i2phone-1001', sealed=True)
    authorization = reg.read_bytes()
    cid = pbx.card_caller_id('<include>' + upgraded + '</include>')
    pbx.provision_sealed(reg, tmp_path, '1001', dict(credential('1001'), default_verified_caller_id=cid), 'i2phone-1001')
    assert cardgen.parse_card(path.read_text()) == dict(old, default_verified_caller_id=cid)
    assert reg.read_bytes() == authorization


def test_receive_only_cards_keep_credentials_across_both_host_roles(tmp_path, monkeypatch):
    pbx = load_configure_pbx()
    monkeypatch.setattr(pbx, 'ETC', tmp_path)
    (tmp_path / 'receive-only').touch()
    bootstrap = pbx.bridge_bootstrap('192.0.2.42', 0, tmp_path / 'absent-router')
    assert bootstrap == {}
    assert list(tmp_path.iterdir()) == [tmp_path / 'receive-only']

    receiver = cardgen.generate('1001', DEST, **bootstrap)
    legacy = credential('1001')
    assert cardgen.public_bootstrap_card(receiver)['sip_password'] == 'gateway-managed'
    assert receiver['bootstrap_mode'] == 'public'
    assert all(field not in receiver for field in cardgen.BOOTSTRAP_FIELDS)
    for index, first in enumerate([legacy, receiver]):
        reg, card = tmp_path / f'reg-{index}', tmp_path / f'card-{index}'
        cardgen.provision(reg, card, first, sealed=True, trial=True)
        credentials = reg.read_bytes()
        original = card.read_bytes()
        assert cardgen.provision(reg, card, receiver, sealed=True, trial=True) == first
        assert card.read_bytes() == original
        restored = cardgen.provision(reg, card, legacy, sealed=True, trial=True)
        assert all(restored[key] == first[key] for key in
                   ('client_ed25519_seed_hex', 'sip_password', 'card_id', 'server_b32'))
        assert 'bootstrap_mode' not in restored
        assert restored['forwarder_url'] == legacy['forwarder_url']
        assert reg.read_bytes() == credentials


def test_receive_only_nginx_retires_only_phone_routes_and_preserves_the_previous_vhost_on_error(tmp_path, monkeypatch):
    from server.deploy import configure_nginx as nginx

    marker = tmp_path / 'receive-only'
    marker.touch()
    conf = tmp_path / 'i2phone.conf'
    monkeypatch.setattr(nginx, 'RECEIVE_ONLY', marker)
    monkeypatch.setattr(nginx, 'NGINX_CONF', conf)
    calls = []
    def run(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, 0)
    monkeypatch.setattr(nginx.subprocess, 'run', run)
    nginx.deploy()
    assert calls == [] and not conf.exists()
    custom = '    location /operator-health { return 204; }\n'
    original = nginx.render_https('example.test', 18767, tmp_path / 'snapshot.tar.gz').replace(
        '    location / {\n        return 404;', custom + '    location / {\n        return 404;')
    conf.write_text(original)
    def failed_test(args, **kwargs):
        raise subprocess.CalledProcessError(1, args)
    monkeypatch.setattr(nginx.subprocess, 'run', failed_test)
    with pytest.raises(subprocess.CalledProcessError):
        nginx.deploy()
    assert conf.read_text() == original
    monkeypatch.setattr(nginx.subprocess, 'run', run)
    nginx.deploy()
    updated = conf.read_text()
    for route in ['/stream', '/snapshot.tar.gz', '/trial/']:
        assert route not in updated
    for line in ['return 404;', '/.well-known/acme-challenge/', custom, 'listen 443 ssl http2;']:
        assert line in updated
    assert calls == [['nginx', '-t'], ['systemctl', 'is-active', '--quiet', 'nginx'], ['systemctl', 'reload', 'nginx']]
    calls.clear()
    nginx.deploy()
    assert calls == [] and conf.read_text() == updated


@pytest.mark.parametrize('receive_only', [False, True])
def test_installer_executes_only_the_services_for_the_host_role(tmp_path, receive_only):
    deploy = Path(__file__).resolve().parents[1] / 'deploy'
    app = tmp_path / 'app'
    etc = tmp_path / 'config'
    bin_dir = tmp_path / 'commands'
    for path in [app / 'deploy', app / 'router', app / 'venv/bin', etc, bin_dir]:
        path.mkdir(parents=True)
    (app / 'deploy/router.sh').write_text('exit 0\n')
    (app / 'router/i2phone-destination.dat').write_bytes(b'test')
    if receive_only:
        (etc / 'receive-only').touch()
    commands = tmp_path / 'commands.log'
    for exe in [*(bin_dir / name for name in ('getent', 'install', 'dnf', 'python3', 'systemctl', 'sleep', 'curl')),
                app / 'venv/bin/python', app / 'venv/bin/pip']:
        exe.write_text(f'#!/bin/sh\necho "{exe.name} $*" >> "{commands}"\n')
        exe.chmod(0o755)
    script = (deploy / 'install.sh').read_text().replace('/opt/i2phone', str(app)).replace('/etc/i2phone', str(etc))
    subprocess.run(['bash', '-c', script], check=True, capture_output=True, env={
        **os.environ, 'PBX_IP': '192.0.2.42', 'PATH': f'{bin_dir}:' + os.environ['PATH']})
    calls = commands.read_text().splitlines()
    assert 'systemctl is-active --quiet i2phone-server' in calls
    assert 'python deploy/configure_pbx.py' in calls
    assert calls.count('python deploy/configure_nginx.py') == 1
    assert ('systemctl disable --now i2phone-netdb.timer i2phone-forwarder.service' in calls) == receive_only
    assert ('systemctl start i2phone-netdb.service' in calls) != receive_only
    assert ('systemctl enable --now i2phone-netdb.timer' in calls) != receive_only
    assert ('systemctl is-active --quiet nginx' in calls) != receive_only
    assert any('restart i2phone-server' in call for call in calls)
    assert any(call.startswith('curl ') for call in calls) != receive_only
    assert (etc / 'forwarder.env').exists() != receive_only
    if receive_only:
        assert not any(call.startswith(('systemctl enable', 'systemctl restart')) and
                       any(service in call for service in ('forwarder', 'netdb', 'nginx')) for call in calls)
        for unit in ['i2phone-forwarder.service', 'i2phone-netdb.service', 'i2phone-netdb.timer']:
            assert 'ConditionPathExists=!/etc/i2phone/receive-only' in (deploy / unit).read_text()


@pytest.mark.parametrize('receive_only', [False, True])
def test_host_role_opens_its_own_ports_and_keeps_existing_web_rules(tmp_path, monkeypatch, receive_only):
    script = (Path(__file__).resolve().parents[1] / 'deploy/open_ports.py').read_text()
    config, marker = tmp_path / 'iptables', tmp_path / 'receive-only'
    existing_http = '-A INPUT -d 192.0.2.42/32 -p tcp --dport 80 -j ACCEPT'
    existing_admin = '-A INPUT -p tcp --dport 443 -s 198.51.100.0/24 -j ACCEPT'
    old_8443 = '-A INPUT -d 192.0.2.42/32 -p tcp --dport 8443 -j ACCEPT'
    deny_new = ('-A INPUT -d 192.0.2.42/32 -p tcp --dport 27769 -m conntrack --ctstate NEW '
                '-m comment --comment i2phone-receive-only -j REJECT --reject-with tcp-reset')
    config.write_text(f'*filter\n:INPUT ACCEPT [0:0]\n{existing_http}\n{existing_admin}\n{old_8443}\n{deny_new}\nCOMMIT\n')
    if receive_only:
        marker.touch()
    calls = []
    def run(args, **kwargs):
        calls.append(args)
        return subprocess.CompletedProcess(args, int('-C' in args))
    monkeypatch.setattr(subprocess, 'run', run)
    monkeypatch.setenv('PBX_IP', '192.0.2.42')
    script = script.replace('/etc/sysconfig/iptables', str(config)).replace('/etc/i2phone/receive-only', str(marker))
    exec(compile(script, 'open_ports.py', 'exec'), {})
    rules = config.read_text().splitlines()
    assert existing_http in rules and existing_admin in rules
    assert '-A INPUT -d 192.0.2.42/32 -p udp --dport 27769 -j ACCEPT' in rules
    assert ('-A INPUT -d 192.0.2.42/32 -p tcp --dport 27769 -j ACCEPT' in rules) != receive_only
    assert (old_8443 in rules) == receive_only
    assert rules.count(deny_new) == int(receive_only)
    if receive_only:
        assert next(line for line in rules if line.startswith('-A ')) == deny_new
    assert any('-I' in args and 'i2phone-receive-only' in args for args in calls) == receive_only
    opened = [(args[args.index('-p') + 1], args[args.index('--dport') + 1]) for args in calls if '-A' in args]
    expected = [('udp', '27769')] if receive_only else [('tcp', '80'), ('tcp', '443'), ('tcp', '27769'), ('udp', '27769')]
    assert opened == expected


@pytest.mark.parametrize('marker,running_unpublished,occupied,restarts', [
    (True, False, True, False), (True, False, False, True),
    (True, True, False, False), (False, False, False, False), (False, True, False, True),
])
def test_i2pd_role_transition_respects_existing_phone_streams(tmp_path, marker, running_unpublished, occupied, restarts):
    deploy = Path(__file__).resolve().parents[1] / 'deploy'
    config, units = tmp_path / 'etc', tmp_path / 'units'
    config.mkdir()
    units.mkdir()
    if marker:
        (config / 'receive-only').touch()
    (tmp_path / 'deploy').symlink_to(deploy, target_is_directory=True)
    (tmp_path / 'cmdline').write_bytes(b'i2pd\0' + (b'--ntcp2.published=false\0' if running_unpublished else b''))
    stubs = 'systemctl() { echo "$*" >> calls; if [[ $1 == show ]]; then echo 1; fi; }\n'
    stubs += 'ss() { echo established; }\n' if occupied else 'ss() { :; }\n'
    script = (deploy / 'configure_router_service.sh').read_text()
    script = script.replace('/opt/i2phone', str(tmp_path)).replace('/etc/i2phone', str(config))
    script = script.replace('/etc/systemd/system', str(units)).replace('/proc/$pid/cmdline', str(tmp_path / 'cmdline'))
    subprocess.run(['bash', '-c', stubs + script], check=True)
    assert ((config / 'i2pd-receive-only.env').exists()) == marker
    assert ('restart i2phone-i2pd' in (tmp_path / 'calls').read_text().splitlines()) == restarts
