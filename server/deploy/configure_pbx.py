"""Install the gateway's dedicated SIP users and dynamic outbound dialplan on the PBX host."""
import base64
import grp
import hashlib
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sys
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cardgen import generate, provision, private_write, server_b32
from bootstrap import snapshot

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


def deploy():
    ip = os.environ.get('PBX_IP', '').strip()
    if not ip:
        raise SystemExit('missing required environment variable PBX_IP')
    import ipaddress
    ipaddress.IPv4Address(ip)
    default_cid = os.environ.get('PBX_DEFAULT_CALLER_ID', '+15550100000').strip()
    default_cid_digits = default_cid.lstrip('+')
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
    if not archive.exists():
        deadline = time.monotonic() + 240
        while True:
            try:
                n = snapshot(router, archive.parent)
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
        for ext in ('1001','1002'):
            name = 'i2phone-' + ext
            pin_path = cards / f'usercard-{ext}.pin'
            if pin_path.exists():
                pin = pin_path.read_text().strip()
            else:
                pin = secrets.token_urlsafe(12)
                write_config(pin_path, pin + '\n', 0, 0, 0o600)
            card = generate(ext, dest, f'wss://{endpoint}/stream', token.read_text().strip(),
                            f'https://{endpoint}/snapshot.tar.gz', digest, caller_id=default_cid)
            card = provision(registry, cards / f'usercard-{ext}.txt', card, name, pin=pin)
            # The gateway owns a dedicated directory identity for each operator.
            user = ET.Element('include')
            u = ET.SubElement(user, 'user', id=name)
            params = ET.SubElement(u, 'params')
            ET.SubElement(params, 'param', name='password', value=card['sip_password'])
            variables = ET.SubElement(u, 'variables')
            for key, val in [('user_context','default'), ('accountcode', name), ('effective_caller_id_number', ext)]:
                ET.SubElement(variables, 'variable', name=key, value=val)
            ET.indent(user)
            directory = FS / 'directory/default'
            st = directory.stat()
            write_config(directory / f'{name}.xml', ET.tostring(user, encoding='unicode') + '\n',
                         st.st_uid, st.st_gid, 0o640)
        os.chown(registry, 0, conf_gid)
        registry.chmod(0o640)
        dialplan = FS / 'dialplan/default/01_outbound_provider.xml'
        old = dialplan.read_text()
        tree = ET.fromstring(old)
        if tree.find(".//action[@application='bridge'][@data='sofia/gateway/provider/$1']") is None:
            raise ValueError('unexpected provider dialplan; inspect before changing')
        # $1 excludes the optional leading plus: the provider expects bare digits.
        verified = r'^\+?([0-9]{1,20})$'
        header = tree.find("./extension[@name='i2phone_verified_caller']/condition[@field='${sip_h_X-Verified-Caller-ID}']")
        if header is not None and header.get('expression') != verified:
            st = dialplan.stat()
            header.set('expression', verified)
            ET.indent(tree)
            write_config(dialplan, ET.tostring(tree, encoding='unicode') + '\n', st.st_uid, st.st_gid, st.st_mode & 0o777)
            if '+OK' not in esl.api('reloadxml'):
                write_config(dialplan, old, st.st_uid, st.st_gid, st.st_mode & 0o777)
                esl.api('reloadxml')
                raise RuntimeError('FreeSWITCH declined the dialplan')
        if tree.find("./extension[@name='i2phone_verified_caller']") is None:
            extension = tree.find("./extension[@name='outbound_provider']")
            cond = extension.find('condition')
            # Preserve the original destination capture and every provider bridge option.
            defaults = ET.Element('extension', name='i2phone_default_caller', **{'continue':'true'})
            fallback = ET.SubElement(defaults, 'condition', field='destination_number', expression=cond.get('expression'))
            for key in ('effective_caller_id_number', 'effective_caller_id_name'):
                action = next((a for a in cond.findall('action') if a.get('application') == 'set'
                               and a.get('data','').startswith(key + '=')), None)
                if action is None:
                    raise ValueError('expected existing provider caller ID defaults')
                cond.remove(action)
                ET.SubElement(fallback, 'action', application='set', data=key + f'={default_cid_digits}')
            idx = list(tree).index(extension)
            tree.insert(idx, defaults)
            dynamic = ET.Element('extension', name='i2phone_verified_caller', **{'continue':'true'})
            ET.SubElement(dynamic, 'condition', field='${sip_network_ip}', expression=r'^(?:127\.0\.0\.1|' + re.escape(ip) + r')$')
            ET.SubElement(dynamic, 'condition', field='${sip_auth_username}', expression=r'^i2phone-[0-9]+$')
            condition = ET.SubElement(dynamic, 'condition', field='${sip_h_X-Verified-Caller-ID}', expression=verified)
            for key in ('effective_caller_id_number','effective_caller_id_name'):
                ET.SubElement(condition, 'action', application='set', data=key + '=$1')
            tree.insert(idx + 1, dynamic)
            backup = ETC / '01_outbound_provider.xml.original'
            if not backup.exists():
                shutil.copy2(dialplan, backup)
            st = dialplan.stat()
            ET.indent(tree)
            write_config(dialplan, ET.tostring(tree, encoding='unicode') + '\n', st.st_uid, st.st_gid, st.st_mode & 0o777)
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
        for ext in ('1001', '1002'):
            if esl.api(f'user_exists id i2phone-{ext} {domain}') != 'true':
                raise RuntimeError(f'FreeSWITCH could not load the SIP user for {ext}')
        print('FreeSWITCH provider', provider(esl), 'domain', domain)
    # Limit NTCP2 entry to the operator's own published relay.
    own = router / 'router.info'
    from bootstrap import records
    local = records(own.read_bytes())
    targets = [f'{ip}:27769']
    if local and f'{ip}:27769' in local[1]:
        targets = local[1]
    (ETC / 'ntcp2-targets').write_text('\n'.join(targets) + '\n')
    (ETC / 'gateway.env').write_text(f'SERVER_B32={server_b32(dest)}\nSIP_HOST={ip}\nSIP_DOMAIN={domain}\n')
    print('Destination', server_b32(dest))


if __name__ == '__main__':
    deploy()
