#!/usr/bin/env python3
"""Check local Markdown link and image destinations. Relative links resolve beside each document."""
import argparse
from pathlib import Path
import re
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
SKIP = {".git", ".venv", "node_modules", "target", "upstream", "vendor"}
LINK = re.compile(r'\]\(\s*(?:<([^>]+)>|((?:\\.|[^()\s]|\([^()\s]*\))+))')
DEFINITION = re.compile(r'^ {0,3}\[[^\]]+\]:\s*(?:<([^>]+)>|(\S+))')


def links(text):
    fence = None
    for line_no, line in enumerate(text.splitlines(), 1):
        marker = re.match(r"^ {0,3}(`{3,}|~{3,})", line)
        if marker:
            delimiter = marker[1]
            if fence is None:
                fence = delimiter
            elif delimiter.startswith(fence):
                fence = None
            continue
        if fence:
            continue
        line = re.sub(r"(`+).*?\1", "", line)
        definition = DEFINITION.match(line)
        for match in ([definition] if definition else LINK.finditer(line)):
            yield line_no, match[1] or match[2]


def markdown(directory):
    for item in sorted(directory.iterdir()):
        if item.name in SKIP or item.is_symlink():
            continue
        if item.is_dir():
            yield from markdown(item)
        elif item.suffix.lower() == ".md":
            yield item


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("paths", nargs="*", type=Path)
    parser.add_argument("--root", type=Path, default=ROOT)
    args = parser.parse_args()
    root = args.root.resolve()
    inputs = args.paths or [root]
    errors, checked = [], 0
    for item in inputs:
        for page in markdown(item) if item.is_dir() else [item]:
            for n, raw in links(page.read_text()):
                uri = urlsplit(raw)
                if uri.scheme or uri.netloc or not uri.path:
                    continue
                rel = unquote(uri.path).replace("\\(", "(").replace("\\)", ")")
                path = (root / rel.lstrip("/") if rel.startswith("/") else page.parent / rel)
                checked += 1
                if not path.exists():
                    errors.append(f"{page}:{n}: missing {raw}")
    if errors:
        raise SystemExit("\n".join(errors))
    print(f"Checked {checked} local Markdown paths")


if __name__ == "__main__":
    main()
