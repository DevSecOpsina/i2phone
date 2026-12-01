#!/usr/bin/env python3
"""Build the loopback Yggdrasil test peer against the pinned source tree."""
import argparse
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
REVISION = '91c5c2029c01fb68b86702628d65e45226a5ee22'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True, help='checkout of asciimoth/ygg')
    parser.add_argument('--out', type=Path, default=ROOT / 'target/ygg-fixture')
    args = parser.parse_args()
    source = args.source.resolve()
    revision = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
    if revision != REVISION:
        raise SystemExit(f'expected pinned Yggdrasil revision {REVISION}, got {revision}')
    target = args.out.resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, CGO_ENABLED='0')
    subprocess.run(['go', 'build', '-o', str(target), str(ROOT / 'scripts/test-ygg-fixture.go')],
                   cwd=source / 'web', env=env, check=True)
    print(f'Built local test peer: {target}')


if __name__ == '__main__':
    main()
