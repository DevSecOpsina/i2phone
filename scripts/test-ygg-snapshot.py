"""Build a test snapshot from unmodified public RIs and one real listener RI."""
import argparse
import io
import ipaddress
from pathlib import Path
import tarfile


def addresses(data):
    try:
        identity_end = 387 + int.from_bytes(data[385:387], 'big')
        stream = io.BytesIO(data[identity_end:-64])
        count = stream.read(9)[8]
        found = []
        for _ in range(count):
            stream.read(9)
            style = stream.read(stream.read(1)[0])
            raw = stream.read(int.from_bytes(stream.read(2), 'big'))
            options = io.BytesIO(raw)
            values = {}
            while options.tell() < len(raw):
                key = options.read(options.read(1)[0])
                if options.read(1) != b'=': return []
                value = options.read(options.read(1)[0])
                if options.read(1) != b';': return []
                values[key] = value
            if style == b'NTCP2' and b'host' in values and b'port' in values and b's' in values and b'i' in values:
                found.append(ipaddress.ip_address(values[b'host'].decode()))
        return found
    except (ValueError, IndexError, UnicodeError):
        return []


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--browser-ri', type=Path, help='signed RouterInfo emitted by the first browser')
    args = parser.parse_args()
    ipv4, mesh = [], []
    with tarfile.open(args.source, 'r:gz') as source:
        for entry in source:
            if not entry.isfile() or not entry.name.rsplit('/', 1)[-1].startswith('routerInfo-') or entry.size > 16384:
                continue
            raw = source.extractfile(entry).read()
            ips = addresses(raw)
            has_ygg = any(ip.version == 6 and ip in ipaddress.ip_network('200::/7') for ip in ips)
            if has_ygg: mesh.append(raw)
            elif any(ip.version == 4 and ip.is_global for ip in ips): ipv4.append(raw)
    if len(ipv4) < 15 or (not args.browser_ri and not mesh):
        raise ValueError(f'need at least 15 IPv4-only records and one mesh record; found {len(ipv4)} and {len(mesh)}')
    records = ipv4[:30] + ([args.browser_ri.read_bytes()] if args.browser_ri else [mesh[0]])
    with tarfile.open(args.out, 'w:gz', format=tarfile.USTAR_FORMAT) as out:
        for index, raw in enumerate(records):
            info = tarfile.TarInfo(f'routerInfo-{index}.dat')
            info.size = len(raw)
            out.addfile(info, io.BytesIO(raw))


if __name__ == '__main__':
    main()
