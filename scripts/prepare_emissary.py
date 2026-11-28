#!/usr/bin/env python3
"""Prepare upstream Emissary without changing an existing developer checkout."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "https://github.com/eepnet/emissary"


def git(*args, cwd=None):
    return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=ROOT / "wasm-core/upstream/emissary")
    parser.add_argument("--revision", help="full commit to reproduce an earlier build (default upstream HEAD)")
    args = parser.parse_args()
    revision = args.revision or git("ls-remote", UPSTREAM, "HEAD").split()[0]
    if not re.fullmatch("[a-f0-9]{40}", revision):
        parser.error("expected a full git commit ID")
    dest = args.destination.resolve()
    if dest.exists():
        if (git("remote", "get-url", "origin", cwd=dest).removesuffix(".git") != UPSTREAM
                or git("rev-parse", "HEAD", cwd=dest) != revision
                or git("status", "--porcelain", "--untracked-files=all", cwd=dest)):
            raise SystemExit("destination differs from the requested clean upstream revision; use --destination for a fresh copy")
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
            checkout = Path(temp) / "emissary"
            git("init", "--quiet", str(checkout))
            git("remote", "add", "origin", UPSTREAM, cwd=checkout)
            git("fetch", "--depth=1", "origin", revision, cwd=checkout)
            git("switch", "--detach", "FETCH_HEAD", cwd=checkout)
            if git("rev-parse", "HEAD", cwd=checkout) != revision:
                raise SystemExit("upstream revision mismatch")
            os.rename(checkout, dest)
    print(f"Emissary {revision} in {dest}")


if __name__ == "__main__":
    main()
