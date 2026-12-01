"""Durable answered-call limits and encrypted, copyable trial invitations."""
import base64
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

if __package__:
    from .cardgen import card_text, private_write
else:
    from cardgen import card_text, private_write

CALL_LIMIT = 3
DURATION = 30
TRIAL_EXTENSIONS = tuple(str(n) for n in range(1002, 1011))
LABEL = b'i2phone/trial/v1/'


class TrialLedger:
    def __init__(self, path):
        self.path = path

    def _open(self):
        conn = sqlite3.connect(self.path, timeout=2)
        conn.execute('CREATE TABLE IF NOT EXISTS trial (extension TEXT PRIMARY KEY, used INTEGER NOT NULL)')
        return conn

    def check(self, extension):
        try:
            with closing(self._open()) as db:
                row = db.execute('SELECT used FROM trial WHERE extension=?', (extension,)).fetchone()
                if row and row[0] >= CALL_LIMIT:
                    raise ValueError('Trial finished (3 answered calls)')
        except sqlite3.Error as exc:
            raise ValueError('Trial accounting unavailable') from exc

    def charge(self, extensions):
        exhausted = set()
        try:
            with closing(self._open()) as db, db:
                db.execute('BEGIN IMMEDIATE')
                for extension in sorted(set(extensions)):
                    db.execute('INSERT OR IGNORE INTO trial VALUES (?,0)', (extension,))
                    changed = db.execute('UPDATE trial SET used=used+1 WHERE extension=? AND used<?',
                                         (extension, CALL_LIMIT)).rowcount
                    if changed != 1:
                        raise ValueError('Trial finished (3 answered calls)')
                    if db.execute('SELECT used FROM trial WHERE extension=?', (extension,)).fetchone()[0] == CALL_LIMIT:
                        exhausted.add(extension)
        except sqlite3.Error as exc:
            raise ValueError('Trial accounting unavailable') from exc
        return exhausted


def publish_invite(card, host, directory, output):
    """The 128-bit secret stays in the invitation. Only its hash is in the HTTPS request."""
    if not re.fullmatch(r'[a-z0-9.-]+', host):
        raise ValueError('invalid trial invitation host')
    output = Path(output)
    if output.exists():
        prior = output.read_text().strip()
        match = re.fullmatch(r'T1-[a-z0-9.-]+:([A-Za-z0-9_-]{22})', prior)
        if not match:
            raise ValueError('unexpected previous trial invitation')
        secret = base64.urlsafe_b64decode(match[1] + '==')
    else:
        secret = secrets.token_bytes(16)
    encoded = base64.urlsafe_b64encode(secret).rstrip(b'=').decode()
    code = f'T1-{host}:{encoded}'
    locator = hashlib.sha256(LABEL + secret).hexdigest()
    directory.mkdir(parents=True, exist_ok=True)
    directory.chmod(0o755)
    nonce = secrets.token_bytes(12)
    # SIP authentication belongs only to the gateway.
    sealed = card_text(dict(card, sip_password='gateway-managed'), sealed=True).strip().encode()
    blob = nonce + AESGCM(secret).encrypt(nonce, sealed, LABEL)
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as temp:
        try:
            temp.write(blob)
            temp.flush()
            os.fchmod(temp.fileno(), 0o644)
            os.replace(temp.name, directory / locator)
        finally:
            Path(temp.name).unlink(missing_ok=True)
    private_write(output, code + '\n')
