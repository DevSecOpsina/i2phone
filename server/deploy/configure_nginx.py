"""Configure nginx with Let's Encrypt TLS (via certbot) for the i2phone gateway."""
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

NGINX_CONF = Path("/etc/nginx/conf.d/i2phone.conf")
WEBROOT = Path("/var/www/certbot")
RENEWAL_HOOK = Path("/etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh")


def require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(f"missing required environment variable {name}")
    return value


def configure_selinux(snapshot_dir: Path) -> None:
    if subprocess.run(["selinuxenabled"], stderr=subprocess.DEVNULL).returncode != 0:
        return
    subprocess.run(["setsebool", "-P", "httpd_can_network_connect", "1"], check=True)
    for target in (WEBROOT, snapshot_dir):
        if target.exists():
            subprocess.run(
                ["chcon", "-R", "-t", "httpd_sys_content_t", str(target)],
                check=False,
            )


def render_http_only(domain: str) -> str:
    return f"""server {{
    listen 80;
    listen [::]:80;
    server_name {domain};

    location /.well-known/acme-challenge/ {{
        root {WEBROOT};
    }}

    location / {{
        return 404;
    }}
}}
"""


def render_https(domain: str, forwarder_port: int, snapshot_path: Path) -> str:
    cert_dir = Path("/etc/letsencrypt/live") / domain
    return f"""server {{
    listen 80;
    listen [::]:80;
    server_name {domain};

    location /.well-known/acme-challenge/ {{
        root {WEBROOT};
    }}

    location / {{
        return 301 https://$host$request_uri;
    }}
}}

server {{
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name {domain};

    ssl_certificate {cert_dir}/fullchain.pem;
    ssl_certificate_key {cert_dir}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;
    ssl_session_cache shared:SSL:10m;
    ssl_session_timeout 1d;

    location = /snapshot.tar.gz {{
        alias {snapshot_path};
        default_type application/gzip;
        add_header Access-Control-Allow-Origin "*" always;
        add_header Cache-Control "no-store" always;
    }}

    location ~ "^/trial/([a-f0-9]{{64}})$" {{
        alias {snapshot_path.parent}/trial/$1;
        default_type application/octet-stream;
        add_header Access-Control-Allow-Origin "*" always;
        add_header Cache-Control "no-store" always;
    }}

    location = /snapshot.tar.gz.json {{
        alias {snapshot_path}.json;
        default_type application/json;
        add_header Access-Control-Allow-Origin "*" always;
        add_header Cache-Control "no-store" always;
    }}

    location = /stream {{
        proxy_pass http://127.0.0.1:{forwarder_port};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        # Voice lanes are small periodic frames: relay each one immediately.
        proxy_buffering off;
        proxy_request_buffering off;
        tcp_nodelay on;
    }}

    location / {{
        return 404;
    }}
}}
"""


RECEIVE_ONLY = Path("/etc/i2phone/receive-only")


def retire_public_routes() -> None:
    if not NGINX_CONF.exists():
        return
    original = NGINX_CONF.read_text()
    # Only remove the four location blocks emitted by render_https. Keep ACME,
    # the default denial, and everything else in the host's existing vhost.
    locations = re.compile(
        r'^    location (?:= /(?:stream|snapshot\.tar\.gz(?:\.json)?)|~ "\^/trial/\(\[a-f0-9\]\{64\}\)\$")'
        r' \{\n.*?^    \}\n', re.MULTILINE | re.DOTALL,
    )
    updated = locations.sub('', original)
    if re.search(r'^\s*location[^\n]*(?:/stream|/snapshot\.tar\.gz|/trial/)', updated, re.MULTILINE):
        raise ValueError("unrecognized public route in i2phone nginx configuration")
    if updated == original:
        return
    # Replace the complete file only after staging it. Keep the previous inode
    # until nginx accepts the configuration so a rejected reload can be retried.
    with tempfile.TemporaryDirectory(dir=NGINX_CONF.parent) as temp:
        saved, staged = Path(temp) / "previous", Path(temp) / "next"
        os.link(NGINX_CONF, saved)
        shutil.copy2(saved, staged)
        staged.write_text(updated)
        os.chown(staged, saved.stat().st_uid, saved.stat().st_gid)
        staged.replace(NGINX_CONF)
        try:
            subprocess.run(["nginx", "-t"], check=True)
            if subprocess.run(["systemctl", "is-active", "--quiet", "nginx"]).returncode == 0:
                subprocess.run(["systemctl", "reload", "nginx"], check=True)
        except BaseException:
            saved.replace(NGINX_CONF)
            raise


def deploy() -> None:
    if RECEIVE_ONLY.is_file():
        retire_public_routes()
        return
    ip = require_env("PBX_IP")
    domain = os.environ.get("PBX_DOMAIN", "").strip() or f"{ip.replace('.', '-')}.sslip.io"
    forwarder_port = int(os.environ.get("FORWARDER_PORT", "18767"))
    snapshot_path = Path(os.environ.get("SNAPSHOT_PATH", "/opt/i2phone/public/snapshot.tar.gz"))

    subprocess.run(
        ["dnf", "-qy", "install", "nginx", "certbot", "python3-certbot-nginx"],
        check=True,
    )
    WEBROOT.mkdir(parents=True, exist_ok=True)
    configure_selinux(snapshot_path.parent)

    cert_file = Path("/etc/letsencrypt/live") / domain / "fullchain.pem"
    if not cert_file.exists():
        NGINX_CONF.write_text(render_http_only(domain))
        subprocess.run(["nginx", "-t"], check=True)
        subprocess.run(["systemctl", "enable", "--now", "nginx"], check=True)
        subprocess.run(["systemctl", "reload", "nginx"], check=True)
        subprocess.run(
            [
                "certbot",
                "certonly",
                "--webroot",
                "-w",
                str(WEBROOT),
                "-d",
                domain,
                "--non-interactive",
                "--agree-tos",
                "--register-unsafely-without-email",
                "--keep-until-expiring",
            ],
            check=True,
        )

    RENEWAL_HOOK.parent.mkdir(parents=True, exist_ok=True)
    RENEWAL_HOOK.write_text("#!/bin/sh\nsystemctl reload nginx\n")
    RENEWAL_HOOK.chmod(0o755)

    NGINX_CONF.write_text(render_https(domain, forwarder_port, snapshot_path))
    subprocess.run(["nginx", "-t"], check=True)
    subprocess.run(["systemctl", "enable", "--now", "nginx"], check=True)
    subprocess.run(["systemctl", "reload", "nginx"], check=True)
    subprocess.run(["systemctl", "enable", "--now", "certbot-renew.timer"], check=False)


if __name__ == "__main__":
    deploy()
