#!/usr/bin/env python3
"""Build the pinned Yggdrasil browser carrier in a disposable checkout."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

REVISION = '91c5c2029c01fb68b86702628d65e45226a5ee22'
REPOSITORY = 'https://github.com/asciimoth/ygg.git'
HERE = Path(__file__).resolve().parent


def run(*args, **kw):
    subprocess.run(args, check=True, **kw)


def copy_licenses(checkout, out, env, goroot):
    licenses = out / 'licenses'
    licenses.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(checkout / 'LICENSE', licenses / 'YGG-LICENSE')
    go_license = goroot / 'LICENSE'
    if not go_license.is_file():
        version = subprocess.check_output(['go', 'env', 'GOVERSION'], text=True).strip()
        match = re.match(r'go(\d+\.\d+)', version)
        if match:
            go_license = Path('/usr/share/doc') / f'golang-{match.group(1)}-go' / 'copyright'
    if not go_license.is_file():
        raise RuntimeError('Go runtime license is unavailable')
    shutil.copyfile(go_license, licenses / 'GO-LICENSE')
    raw = subprocess.check_output(['go', 'list', '-deps', '-json', '-mod=readonly', '.'],
                                  cwd=checkout / 'web', env=env, text=True)
    decoder = json.JSONDecoder()
    modules = {}
    while raw.strip():
        item, end = decoder.raw_decode(raw.lstrip())
        raw = raw.lstrip()[end:]
        module = item.get('Module')
        if module and module.get('Path') != 'github.com/asciimoth/ygg/web':
            key = (module['Path'], module.get('Version', '(local)'))
            modules[key] = Path(module.get('Replace', module).get('Dir', module.get('Dir', '')))
    lines = [f'Yggdrasil source: {REPOSITORY} at {REVISION}',
             'YGG-LICENSE includes upstream LGPL-3.0 and its linking exception.',
             'GO-LICENSE covers the Go runtime and wasm_exec.js.', '']
    for (name, version), directory in sorted(modules.items()):
        label = hashlib.sha256(f'{name}@{version}'.encode()).hexdigest()[:16]
        files = [p for p in directory.iterdir() if p.is_file() and
                 p.name.lower().startswith(('license', 'copying', 'notice'))] if directory.is_dir() else []
        # ygglib is a submodule of the pinned repository and covered by its root license.
        if not files and name == 'github.com/asciimoth/ygg/ygglib':
            lines.append(f'{name}@{version}: YGG-LICENSE')
            continue
        if not files:
            raise RuntimeError(f'no license or notice found for Go module {name}@{version}')
        target = licenses / label
        target.mkdir(exist_ok=True)
        for file in files:
            shutil.copyfile(file, target / file.name)
        lines.append(f'{name}@{version}: {label}/' + ', '.join(p.name for p in files))
    (licenses / 'NOTICE').write_text('\n'.join(lines) + '\n')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out', required=True, type=Path)
    p.add_argument('--source', default=REPOSITORY, help='upstream repository or local mirror')
    args = p.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='i2phone-ygg-build-') as tmp:
        checkout = Path(tmp) / 'ygg'
        checkout.mkdir()
        run('git', '-C', str(checkout), 'init', '--quiet')
        run('git', '-C', str(checkout), 'fetch', '--quiet', '--depth=1', args.source, REVISION)
        run('git', '-C', str(checkout), 'checkout', '--quiet', '--detach', 'FETCH_HEAD')
        actual = subprocess.check_output(['git', '-C', str(checkout), 'rev-parse', 'HEAD'], text=True).strip()
        if actual != REVISION:
            raise RuntimeError('unexpected Yggdrasil revision')
        main_go = checkout / 'web' / 'main.go'
        source = main_go.read_text()
        start = source.index('func main() {')
        end = source.index('\nfunc startNode(', start)
        source = source[:start] + 'func main() { registerPhoneAPI(); select {} }\n' + source[end:]
        # The core reads and verifies peer key pins. The WebSocket server
        # receives only the published HTTP path, without overlay options.
        dial_target = 'target := u.String()'
        if source.count(dial_target) != 1:
            raise RuntimeError('upstream WebSocket dial target changed')
        source = source.replace(dial_target, 'wireURL := *u\n\twireURL.RawQuery = ""\n\ttarget := wireURL.String()')
        original_ctor = 'func newBrowserNode(start startConfig) (*browserNode, error) {'
        if source.count(original_ctor) != 1:
            raise RuntimeError('upstream browser node constructor changed')
        # Let upstream's deferred cleanup see errors returned from shadowed
        # if-statements (including Attach and AddPeer failures).
        source = source.replace(original_ctor, 'func newBrowserNode(start startConfig) (result *browserNode, err error) {')
        original = 'n.autopeer = startAutoPeer(log, coreNode, start)'
        if source.count(original) != 1:
            raise RuntimeError('upstream autopeer implementation changed')
        # Only configured peers are allowed; do not silently contact the demo catalog.
        source = source.replace(original, '_ = log // i2phone supplies explicit peers')
        # The demo logs node identity and peer addresses to the console. The
        # phone keeps network addresses out of user-facing diagnostics.
        log_start = source.index('func logLine(kind, message string) {')
        log_end = source.index('\nvar _ transport.Transport', log_start)
        source = source[:log_start] + 'func logLine(kind, message string) {}\n' + source[log_end:]
        main_go.write_text(source)
        shutil.copyfile(HERE / 'ygg-wasm' / 'phone.go', checkout / 'web' / 'phone.go')
        env = dict(os.environ, GOOS='js', GOARCH='wasm', GOWORK='off')
        # VTun's upstream listener fixes a 4096-connection backlog. Add a
        # bounded listener to a disposable copy of the exact pinned module.
        module = json.loads(subprocess.check_output([
            'go', 'mod', 'download', '-json', 'github.com/asciimoth/gonnect-netstack@v0.9.1'
        ], cwd=checkout / 'web', env=env, text=True))
        netstack = Path(tmp) / 'gonnect-netstack'
        shutil.copytree(module['Dir'], netstack)
        (netstack / 'vtun').chmod(0o755)
        shutil.copyfile(HERE / 'ygg-wasm' / 'bounded_listener.go', netstack / 'vtun' / 'i2phone_listener.go')
        run('go', 'mod', 'edit', '-replace', f'github.com/asciimoth/gonnect-netstack={netstack}', cwd=checkout / 'web', env=env)
        run('go', 'build', '-trimpath', '-mod=readonly', '-o', str(out / 'ygg.wasm'), '.', cwd=checkout / 'web', env=env)
        goroot = Path(subprocess.check_output(['go', 'env', 'GOROOT'], text=True).strip())
        runtime = goroot / 'lib' / 'wasm' / 'wasm_exec.js'
        if not runtime.is_file():
            runtime = goroot / 'misc' / 'wasm' / 'wasm_exec.js'
        shutil.copyfile(runtime, out / 'wasm_exec.js')
        copy_licenses(checkout, out, env, goroot)
        print(f'Built pinned Yggdrasil {actual} in {out}')


if __name__ == '__main__':
    main()
