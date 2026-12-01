#!/usr/bin/env python3
"""Linux x86-64 isolated native i2pd/production browser Yggdrasil integration.

Requires Docker, a local ubuntu:24.04 image, i2pd and Python on the host, and
playwright-core/Chromium. Build target/ygg-fixture, target/ygg-pkg and
target/browser-router-pkg first; pass a fresh public RI archive with --snapshot.
The container has no network, a private TUN and no access to host network routes.
"""
import argparse
import functools
import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--snapshot', type=Path, required=True)
    parser.add_argument('--fixture', type=Path, default=ROOT / 'target/ygg-fixture')
    parser.add_argument('--carrier', type=Path, default=ROOT / 'target/ygg-pkg')
    parser.add_argument('--router', type=Path, default=ROOT / 'target/browser-router-pkg')
    parser.add_argument('--image', default='ubuntu:24.04')
    args = parser.parse_args()
    for item in (args.snapshot, args.fixture, args.carrier, args.router):
        if not item.exists():
            raise SystemExit(f'missing test dependency: {item}')
    with tempfile.TemporaryDirectory(prefix='i2phone-ygg-mesh-') as temp:
        directory = Path(temp)
        name = directory.name
        env = dict(os.environ, I2PHONE_YGG_MESH_DIR=str(directory))
        peer = subprocess.Popen([str(args.fixture.resolve())], stdout=subprocess.PIPE, text=True, env=env)
        container = None
        server = None
        try:
            line = peer.stdout.readline()
            if not line:
                raise RuntimeError('local Ygg peer failed to start')
            info = json.loads(line)
            ip = info['ip']
            shutil.copyfile(ROOT / 'scripts/test-ygg-mesh-guest.py', directory / 'guest.py')
            cmd = [
                'docker', 'run', '--pull=never', '--rm', '--name', name, '--network', 'none',
                '--cap-drop', 'ALL', '--cap-add', 'NET_ADMIN', '--cap-add', 'MKNOD',
                '--cap-add', 'DAC_OVERRIDE',
                '--device-cgroup-rule', 'c 10:200 rw',
                '-v', f'{directory}:/run/i2test', '-v', '/usr:/hostusr:ro',
                '-e', 'PYTHONHOME=/hostusr', '-e', f'I2PHONE_TEST_MESH_IP={ip}', args.image,
                'sh', '-ec', 'mkdir -p /dev/net; mknod /dev/net/tun c 10 200; '
                'exec /hostusr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 '
                '--library-path /hostusr/lib/x86_64-linux-gnu '
                '/hostusr/bin/python3 /run/i2test/guest.py',
            ]
            container = subprocess.Popen(cmd)
            for _ in range(160):
                if container.poll() is not None:
                    raise RuntimeError(f'isolated i2pd exited: {container.returncode}')
                if (directory / 'native-ri.dat').is_file():
                    break
                time.sleep(.1)
            else:
                raise RuntimeError('isolated i2pd startup timed out')
            site = directory / 'site'
            site.mkdir()
            (site / 'index.html').write_text('<!doctype html><title>local Ygg mesh test</title>')
            for target, source in (
                ('router', args.router), ('ygg-wasm', args.carrier),
                ('ygg-wasm.js', ROOT / 'ui/ygg-wasm.js'),
                ('client.js', ROOT / 'scripts/test-ygg-mesh-client.js'),
            ):
                (site / target).symlink_to(source.resolve())
            snapshot = site / 'snapshot.tar.gz'
            subprocess.run([sys.executable, str(ROOT / 'scripts/test-ygg-snapshot.py'), '--source',
                            str(args.snapshot.resolve()), '--browser-ri', str(directory / 'native-ri.dat'),
                            '--out', str(snapshot)], check=True)
            server = http.server.ThreadingHTTPServer(('127.0.0.1', 0),
                functools.partial(http.server.SimpleHTTPRequestHandler, directory=site))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            subprocess.run(['node', str(ROOT / 'scripts/test-ygg-mesh-browser.cjs'),
                            f'http://127.0.0.1:{server.server_port}/', info['spki'], info['peer'],
                            hashlib.sha256(snapshot.read_bytes()).hexdigest(), f'[{ip}]:19992',
                            str(directory)], check=True, timeout=110)
        finally:
            if server:
                server.shutdown()
                server.server_close()
            if container and container.poll() is None:
                subprocess.run(['docker', 'stop', '-t', '1', name], stdout=subprocess.DEVNULL, timeout=10)
                container.wait(timeout=10)
            if peer.poll() is None:
                peer.send_signal(signal.SIGINT)
                try:
                    peer.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    peer.kill()
                    peer.wait()
            logfile = directory / 'ntcp2.log'
            if logfile.exists():
                print(logfile.read_text()[-5000:], flush=True)


if __name__ == '__main__':
    main()
