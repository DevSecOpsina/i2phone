"""Install the gateway's dedicated SIP users and dynamic outbound dialplan on the PBX host."""
import base64
import grp
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sys
import time
import xml.etree.ElementTree as ET
from xml.parsers import expat

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cardgen import generate, number, provision, private_write, server_b32
from bootstrap import snapshot, snapshot_targets
from trial import TRIAL_EXTENSIONS, publish_invite

BASE = Path("/opt/i2phone")
ETC = Path("/etc/i2phone")
FS = Path("/usr/local/freeswitch/conf")


class Console:
    def __enter__(self):
        secrets_file = Path('/root/fs-secrets.txt').read_text()
        password = re.search(r'(?m)^ESL_PASSWORD\s*[:=]\s*(\S+)', secrets_file)[1].strip("'\x22")
        self.socket = socket.create_connection(('127.0.0.1',8021), timeout=6)
        self.file = self.socket.makefile('rb')
        self.read()
        self.socket.sendall(f'auth {password}\n\n'.encode())
        headers, _ = self.read()
        if not headers.get('reply-text','').startswith('+OK'):
            raise RuntimeError('FreeSWITCH console rejected authentication')
        return self

    def read(self):
        headers = {}
        while True:
            line = self.file.readline(8192)
            if not line:
                raise EOFError('FreeSWITCH console closed')
            if not line.strip():
                break
            k, v = line.decode().strip().split(':', 1)
            headers[k.lower()] = v.strip()
        return headers, self.file.read(int(headers.get('content-length', 0))).decode().strip()

    def api(self, command):
        self.socket.sendall(f'api {command}\n\n'.encode())
        return self.read()[1]

    def __exit__(self, *_):
        self.file.close()
        self.socket.close()


def provider(esl):
    row = esl.api('sofia status gateway provider')
    if not re.search(r'(?m)^State\s+REGED\s*$', row) or not re.search(r'(?m)^Status\s+UP\s*$', row):
        raise RuntimeError('provider gateway is not REGED/UP')
    return 'REGED/UP'


def write_config(path, data, uid, gid, mode):
    private_write(path, data)
    os.chown(path, uid, gid)
    path.chmod(mode)


def provision_sealed(registry, cards, ext, card, sip_user, trial=False):
    """Issue or refresh an operator card as a sealed I2PHONE-CARD-V2 file.

    Operators open the card with the file alone: no PIN is created. A card of
    an earlier deployment that is still PIN-encrypted is opened once with its
    stored PIN, rewritten sealed with the same Ed25519 key and SIP password,
    and the obsolete PIN file is removed.
    """
    pin_path = Path(cards) / f'usercard-{ext}.pin'
    old_pin = pin_path.read_text().strip() if pin_path.exists() else None
    card = provision(registry, Path(cards) / f'usercard-{ext}.txt', card, sip_user, pin=old_pin, sealed=True, trial=trial)
    pin_path.unlink(missing_ok=True)
    return card


def _tag_end(data, start):
    """Offset just past the tag that opens at start. A '>' inside a quoted attribute is not its end."""
    quote = None
    for index in range(start, len(data)):
        char = data[index:index + 1]
        if quote:
            if char == quote:
                quote = None
        elif char in (b'"', b"'"):
            quote = char
        elif char == b'>':
            return index + 1
    raise ValueError('unterminated XML tag')


def strip_default_password_condition(text):
    """Remove the stock check that compares ${default_password} with 1234.

    FreeSWITCH traces every dialplan condition with its expanded value, so that
    check writes the directory password into freeswitch.log on each call.

    Only the guard directly inside <context name="default"> -> <extension
    name="global"> is in scope. A condition on the same field in any other
    extension or context is never touched and never refused.

    The element is located with an XML parser and cut out of the original
    text by its exact extent, whether it is written with a closing tag or
    self-closing. Comments, formatting and every other element stay
    byte-identical. Anything other than the single stock condition (another
    expression, or children besides its log and sleep actions) is refused.
    """
    data = text.encode()
    parser = expat.ParserCreate()
    stack, found = [], []

    def start(name, attrs):
        if stack and stack[-1]['target']:
            stack[-1]['children'].append((name, attrs.get('application')))
        # Only the stock guard is in scope: a direct child of the "global"
        # extension that is itself a direct child of the "default" context, so
        # a context nested inside "default" cannot match by ancestry. The same field tested by
        # a custom route anywhere else is left alone.
        path = [(element['name'], element['label']) for element in stack]
        in_scope = path[-2:] == [('context', 'default'), ('extension', 'global')]
        target = in_scope and name == 'condition' and attrs.get('field') == '${default_password}'
        stack.append(dict(name=name, label=attrs.get('name'), target=target, expression=attrs.get('expression'),
                          begin=parser.CurrentByteIndex, children=[]))

    def end(name):
        element = stack.pop()
        if not element['target']:
            return
        # An empty-element tag ends where its own tag ends. Otherwise the
        # parser is positioned on the closing tag.
        stop = _tag_end(data, element['begin'])
        if data[stop - 2:stop] != b'/>':
            stop = _tag_end(data, parser.CurrentByteIndex)
        if (element['expression'] != '^1234$' or any(
                child != 'action' or application not in ('log', 'sleep')
                for child, application in element['children'])):
            raise ValueError('unexpected default_password condition; inspect before changing')
        found.append((element['begin'], stop))

    parser.StartElementHandler, parser.EndElementHandler = start, end
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        raise ValueError(f'dialplan is not well-formed XML: {exc}') from None
    if not found:
        return text, False
    if len(found) > 1:
        raise ValueError('unexpected default_password conditions; inspect before changing')
    begin, stop = found[0]
    # Take the element's own line with it: indentation before, line break after.
    while begin and data[begin - 1:begin] in (b' ', b'\t'):
        begin -= 1
    while data[stop:stop + 1] in (b' ', b'\t'):
        stop += 1
    if data[stop:stop + 2] == b'\r\n':
        stop += 2
    elif data[stop:stop + 1] == b'\n':
        stop += 1
    return (data[:begin] + data[stop:]).decode(), True


def harden_logging(esl, conf=FS, backups=ETC, log=Path('/usr/local/freeswitch/log/freeswitch.log')):
    """Keep the directory password out of the log. The provider trunk is only verified, never changed."""
    dialplan = Path(conf) / 'dialplan/default.xml'
    if dialplan.exists():
        old = dialplan.read_text()
        new, changed = strip_default_password_condition(old)
        if changed:
            ET.fromstring(new)
            backup = Path(backups) / 'default.xml.original'
            st = dialplan.stat()
            if not backup.exists():
                write_config(backup, old, st.st_uid, st.st_gid, 0o600)
            write_config(dialplan, new, st.st_uid, st.st_gid, st.st_mode & 0o777)
            try:
                if '+OK' not in esl.api('reloadxml'):
                    raise RuntimeError('FreeSWITCH declined the dialplan')
                provider(esl)
            except BaseException:
                write_config(dialplan, old, st.st_uid, st.st_gid, st.st_mode & 0o777)
                esl.api('reloadxml')
                raise
    log = Path(log)
    if log.exists():
        log.chmod(0o640)


        print('FreeSWITCH dialplan/logging hardened')


OUTBOUND_EXPR = r'^(?:\+|00|0)?([1-9]\d{6,19})$'
VERIFIED_CALLER_EXPR = r'^\+?([0-9]{1,20})$'


def card_caller_id(xml_text, override=None):
    """Use the operator override or the literal caller ID of the provider route."""
    value = (override or '').strip()
    if not value:
        tree = ET.fromstring(xml_text)
        route = tree.find("./extension[@name='i2phone_default_caller']")
        if route is None:
            route = tree.find("./extension[@name='outbound_provider']")
        if route is None:
            raise ValueError('missing provider route for default caller ID')
        actions = route.findall("./condition[@field='destination_number']/action[@application='set']")
        values = {action.get('data').split('=', 1)[1].strip() for action in actions
                  if action.get('data', '').startswith('effective_caller_id_number=')}
        if len(values) != 1:
            raise ValueError('set PBX_DEFAULT_CALLER_ID or configure one outbound provider caller ID')
        value = values.pop()
    if re.fullmatch(r'(?:00)?49[1-9][0-9]{5,12}', value):
        return '+' + value.removeprefix('00')
    return number(value)


def update_outbound_dialplan(xml_text, ip, default_cid_digits, units_per_minute=None):
    """Ensure 01_outbound_provider.xml routes international and trunk-prefixed calls via provider."""
    tree = ET.fromstring(xml_text)
    if tree.find(".//action[@application='bridge'][@data='sofia/gateway/provider/$1']") is None:
        raise ValueError('unexpected provider dialplan; inspect before changing')
    changed = False

    def upgrade_outbound_condition(ext_name):
        nonlocal changed
        ext = tree.find(f"./extension[@name='{ext_name}']")
        if ext is None:
            return
        cond = ext.find("./condition[@field='destination_number']")
        if cond is not None and cond.get('expression') in (r'^0(\d+)$', None):
            cond.set('expression', OUTBOUND_EXPR)
            changed = True

    upgrade_outbound_condition('outbound_provider')
    upgrade_outbound_condition('i2phone_default_caller')

    header = tree.find("./extension[@name='i2phone_verified_caller']/condition[@field='${sip_h_X-Verified-Caller-ID}']")
    if header is not None and header.get('expression') != VERIFIED_CALLER_EXPR:
        header.set('expression', VERIFIED_CALLER_EXPR)
        changed = True

    if tree.find("./extension[@name='i2phone_verified_caller']") is None:
        extension = tree.find("./extension[@name='outbound_provider']")
        cond = extension.find('condition')
        # Preserve the original destination capture and every provider bridge option.
        defaults = ET.Element('extension', name='i2phone_default_caller', **{'continue': 'true'})
        fallback = ET.SubElement(defaults, 'condition', field='destination_number', expression=cond.get('expression'))
        for key in ('effective_caller_id_number', 'effective_caller_id_name'):
            action = next((a for a in cond.findall('action') if a.get('application') == 'set'
                           and a.get('data', '').startswith(key + '=')), None)
            if action is None:
                raise ValueError('expected existing provider caller ID defaults')
            cond.remove(action)
            ET.SubElement(fallback, 'action', application='set', data=key + f'={default_cid_digits}')
        idx = list(tree).index(extension)
        tree.insert(idx, defaults)
        dynamic = ET.Element('extension', name='i2phone_verified_caller', **{'continue': 'true'})
        ET.SubElement(dynamic, 'condition', field='${sip_network_ip}', expression=r'^(?:127\.0\.0\.1|' + re.escape(ip) + r')$')
        ET.SubElement(dynamic, 'condition', field='${sip_auth_username}', expression=r'^i2phone-[0-9]+$')
        condition = ET.SubElement(dynamic, 'condition', field='${sip_h_X-Verified-Caller-ID}', expression=VERIFIED_CALLER_EXPR)
        for key in ('effective_caller_id_number', 'effective_caller_id_name'):
            ET.SubElement(condition, 'action', application='set', data=key + '=$1')
        tree.insert(idx + 1, dynamic)
        changed = True

    outbound = tree.find("./extension[@name='outbound_provider']/condition[action]")
    bridge = outbound.find("action[@application='bridge']") if outbound is not None else None
    if bridge is None:
        raise ValueError("expected outbound provider bridge")
    if units_per_minute is None:
        stored_rate = next((a.get("data").split("=", 1)[1] for a in outbound.findall("action")
                            if a.get("application") == "set" and
                            a.get("data", "").startswith("i2phone_units_per_minute=")), "60")
        units_per_minute = stored_rate
    units_per_minute = int(units_per_minute)
    if not 0 <= units_per_minute <= 1000000:
        raise ValueError("invalid I2PHONE_UNITS_PER_MINUTE")
    for key, value in (("i2phone_provider_call", "true"), ("i2phone_units_per_minute", str(units_per_minute))):
        data = f"{key}={value}"
        existing = next((a for a in outbound.findall("action") if a.get("application") == "set"
                         and a.get("data", "").startswith(key + "=")), None)
        if existing is None:
            outbound.insert(list(outbound).index(bridge), ET.Element("action", application="set", data=data))
            changed = True
        elif existing.get("data") != data:
            existing.set("data", data)
            changed = True

    if not changed:
        return xml_text, False
    ET.indent(tree)
    return ET.tostring(tree, encoding='unicode') + '\n', True


def configure_operator(registry, cards, card, tls_domain):
    ext = card["operator_extension"]
    name = 'i2phone-' + ext
    trial = ext in TRIAL_EXTENSIONS
    card = provision_sealed(registry, cards, ext, card, name, trial=trial)
    password = card['sip_password']
    if trial:
        password = json.loads(registry.read_text())[ext]['gateway_sip_password']
        publish_invite(card, tls_domain, BASE / 'public/trial', cards / f'trial-{ext}.txt')
    # The gateway owns a dedicated directory identity for each operator.
    user = ET.Element('include')
    u = ET.SubElement(user, 'user', id=name)
    params = ET.SubElement(u, 'params')
    ET.SubElement(params, 'param', name='password', value=password)
    variables = ET.SubElement(u, 'variables')
    for key, val in [('user_context','default'), ('accountcode', name), ('effective_caller_id_number', ext)]:
        ET.SubElement(variables, 'variable', name=key, value=val)
    ET.indent(user)
    directory = FS / 'directory/default'
    st = directory.stat()
    write_config(directory / f'{name}.xml', ET.tostring(user, encoding='unicode') + '\n',
                 st.st_uid, st.st_gid, 0o640)


def deploy():
    ip = os.environ.get('PBX_IP', '').strip()
    if not ip:
        raise SystemExit('missing required environment variable PBX_IP')
    import ipaddress
    ipaddress.IPv4Address(ip)
    conf_gid = grp.getgrnam('i2phone').gr_gid
    cards = ETC / 'cards'
    cards.mkdir(exist_ok=True, mode=0o700)
    token = ETC / 'forwarder-capability'
    if not token.exists():
        private_write(token, secrets.token_urlsafe(32) + '\n')
    os.chown(token, 0, conf_gid)
    token.chmod(0o640)
    router = BASE / 'router'
    raw = (router / 'i2phone-destination.dat').read_bytes()
    public = raw[:387 + int.from_bytes(raw[385:387], 'big')]
    dest = base64.b64encode(public).decode()
    archive = BASE / 'public/snapshot.tar.gz'
    try:
        targets = snapshot_targets(archive)
    except (FileNotFoundError, ValueError):
        deadline = time.monotonic() + 240
        while True:
            try:
                n = snapshot(router, archive.parent)
                targets = snapshot_targets(archive)
                print(f'Snapshot contains {n} signed RouterInfos', flush=True)
                break
            except ValueError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(3)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    tls_domain = os.environ.get('PBX_DOMAIN', ip.replace('.', '-') + '.sslip.io').strip()
    endpoint = tls_domain
    registry = ETC / 'authorized-cards.json'
    with Console() as esl:
        provider(esl)
        domain = esl.api('global_getvar domain')
        if not re.fullmatch(r'[\w.-]+', domain):
            raise ValueError('invalid FreeSWITCH domain')
        dialplan = FS / 'dialplan/default/01_outbound_provider.xml'
        old = dialplan.read_text()
        default_cid = card_caller_id(old, os.environ.get('PBX_DEFAULT_CALLER_ID'))
        default_cid_digits = default_cid.lstrip('+')
        for ext in ('1001', *TRIAL_EXTENSIONS):
            card = generate(ext, dest, f'wss://{endpoint}/stream', token.read_text().strip(),
                            f'https://{endpoint}/snapshot.tar.gz', digest, caller_id=default_cid)
            configure_operator(registry, cards, card, tls_domain)
        os.chown(registry, 0, conf_gid)
        registry.chmod(0o640)
        needs_backup = ET.fromstring(old).find("./extension[@name='i2phone_verified_caller']") is None
        new, changed = update_outbound_dialplan(old, ip, default_cid_digits,
                                                os.environ.get("I2PHONE_UNITS_PER_MINUTE"))
        if changed:
            if needs_backup:
                backup = ETC / '01_outbound_provider.xml.original'
                if not backup.exists():
                    shutil.copy2(dialplan, backup)
            st = dialplan.stat()
            write_config(dialplan, new, st.st_uid, st.st_gid, st.st_mode & 0o777)
            try:
                if '+OK' not in esl.api('reloadxml'):
                    raise RuntimeError('FreeSWITCH declined the dialplan')
                provider(esl)
            except BaseException:
                write_config(dialplan, old, st.st_uid, st.st_gid, st.st_mode & 0o777)
                esl.api('reloadxml')
                raise
        elif '+OK' not in esl.api('reloadxml'):
            raise RuntimeError('FreeSWITCH declined directory reload')
        for ext in ('1001', *TRIAL_EXTENSIONS):
            if esl.api(f'user_exists id i2phone-{ext} {domain}') != 'true':
                raise RuntimeError(f'FreeSWITCH could not load the SIP user for {ext}')
        harden_logging(esl)
        print('FreeSWITCH provider', provider(esl), 'domain', domain)
    # Only peer endpoints verified in the bootstrap snapshot are reachable.
    (ETC / 'ntcp2-targets').write_text('\n'.join(targets) + '\n')
    (ETC / 'gateway.env').write_text(f'SERVER_B32={server_b32(dest)}\nSIP_HOST={ip}\nSIP_DOMAIN={domain}\n')
    print('Destination', server_b32(dest))


if __name__ == '__main__':
    deploy()
