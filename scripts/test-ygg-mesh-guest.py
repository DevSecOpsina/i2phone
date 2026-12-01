#!/usr/bin/env python3
"""Disposable, isolated i2pd mesh fixture. Run only in a --network none container.

The peer owns peer.sock; each Unix datagram contains one complete raw IP packet.
Only the public router.info and diagnostic logs are copied to /run/i2test.
"""
import errno
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import selectors
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time

ROOT = Path('/run/i2test')
LOADER = '/hostusr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'
LIBDIR = '/hostusr/lib/x86_64-linux-gnu'
GUEST = ROOT / 'guest.sock'
PEER = ROOT / 'peer.sock'
TUNSETIFF = 0x400454ca
IFF_TUN, IFF_NO_PI = 0x0001, 0x1000


def host_program(program, *args):
    return [LOADER, '--library-path', LIBDIR, program, *args]


def write_result(result):
    tmp = ROOT / 'result.json.tmp'
    tmp.write_text(json.dumps(result, sort_keys=True) + '\n')
    os.chmod(tmp, 0o644)
    os.replace(tmp, ROOT / 'result.json')


def main():
    os.umask(0o022)
    ip = ipaddress.IPv6Address(os.environ['I2PHONE_TEST_MESH_IP'])
    if ip not in ipaddress.IPv6Network('200::/7'):
        raise ValueError('expected Yggdrasil 200::/7 IPv6 address')
    ROOT.mkdir(parents=True, exist_ok=True)
    result = {'ready': False, 'i2np_block_observed': False, 'timed_out': False,
              'packets_to_peer': 0, 'packets_from_peer': 0, 'packet_drops': 0}
    write_result(result)
    if GUEST.exists() or GUEST.is_socket():
        GUEST.unlink()
    tun = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(tun, TUNSETIFF, struct.pack('16sH', b'yggtest', IFF_TUN | IFF_NO_PI))
    ipcmd = lambda *args: subprocess.run(host_program('/hostusr/bin/ip', *args), check=True)
    ipcmd('link', 'set', 'lo', 'up')
    ipcmd('link', 'set', 'dev', 'yggtest', 'mtu', '1500', 'up')
    ipcmd('-6', 'addr', 'add', f'{ip}/7', 'dev', 'yggtest', 'nodad')
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_NONBLOCK)
    sock.bind(str(GUEST))
    os.chmod(GUEST, 0o666)
    selector = selectors.DefaultSelector()
    selector.register(tun, selectors.EVENT_READ, 'tun')
    selector.register(sock, selectors.EVENT_READ, 'socket')
    deadline = time.monotonic() + 150
    proc = None
    try:
        with tempfile.TemporaryDirectory(prefix='i2phone-mesh-i2pd-') as temp:
            data = Path(temp)
            config = data / 'i2pd.conf'
            config.write_text('ipv4=false\nipv6=true\nnat=false\n'
                              '[meshnets]\nyggdrasil=true\nyggaddress=' + str(ip) + '\n')
            cmd = host_program('/hostusr/bin/i2pd', f'--datadir={data}', f'--conf={config}',
                '--tunconf=/dev/null', '--port=19992', '--ntcp2.port=19992',
                '--ntcp2.published=true', f'--address6={ip}', '--ssu2.enabled=false',
                '--http.enabled=false', '--httpproxy.enabled=false', '--socksproxy.enabled=false',
                '--sam.enabled=false', '--addressbook.enabled=false', '--nettime.enabled=false',
                '--upnp.enabled=false', '--reseed.threshold=0', '--reseed.file=/dev/null',
                '--log=stdout', '--logclftime', '--loglevel=debug')
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True, bufsize=1)
            state = {'listening': False, 'i2np': False}
            def read_logs():
                with (ROOT / 'ntcp2.log').open('w') as log:
                    for line in proc.stdout:
                        if 'Start listening' in line and '19992' in line:
                            state['listening'] = True
                        if 'NTCP2:' in line:
                            log.write(line)
                            log.flush()
                            if line.split('NTCP2:', 1)[1].strip() == 'I2NP':
                                state['i2np'] = True
            threading.Thread(target=read_logs, daemon=True).start()
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f'i2pd exited with status {proc.returncode}')
                if state['listening'] and not result['ready'] and (data / 'router.info').exists():
                    staged_ri = ROOT / 'native-ri.dat.tmp'
                    shutil.copyfile(data / 'router.info', staged_ri)
                    os.chmod(staged_ri, 0o644)
                    os.replace(staged_ri, ROOT / 'native-ri.dat')
                    result['ready'] = True
                    write_result(result)
                if state['i2np'] and not result['i2np_block_observed']:
                    result['i2np_block_observed'] = True
                    write_result(result)
                for key, _ in selector.select(timeout=0.1):
                    try:
                        if key.data == 'tun':
                            packet = os.read(tun, 65535)
                            sock.sendto(packet, str(PEER))
                            result['packets_to_peer'] += 1
                        else:
                            packet, sender = sock.recvfrom(65535)
                            if os.path.basename(sender) != 'peer.sock' or len(packet) > 1500:
                                result['packet_drops'] += 1
                                continue
                            os.write(tun, packet)
                            result['packets_from_peer'] += 1
                    except OSError as error:
                        if error.errno in (errno.ENOENT, errno.EAGAIN, errno.ENOBUFS, errno.ECONNREFUSED):
                            result['packet_drops'] += 1
                        else:
                            raise
            result['timed_out'] = True
    except Exception as error:
        result['error'] = str(error)
        raise
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        write_result(result)
        selector.close()
        sock.close()
        os.close(tun)
        GUEST.unlink(missing_ok=True)


if __name__ == '__main__':
    main()
