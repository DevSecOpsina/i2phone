#!/usr/bin/env python3
"""Build the in-browser Arti client and its Snowflake WebSocket transport."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
from urllib.request import urlopen
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
SOURCE = HERE / "tor"
TOR_JS = "9d503b41e8cc40ad1617d3656cc15d50ff0524f5"
ARTI = "ba45ceb903dbf7050ca1e2809de4231062c37a1c"
SNOWFLAKE = "gitlab.torproject.org/tpo/anti-censorship/pluggable-transports/snowflake/v2"
VERSION = "v2.15.4"
ARCHIVES = {
    "tor-js.tar.gz": (f"https://codeload.github.com/ethereum/tor-js/tar.gz/{TOR_JS}",
                      "991f9cb0e89d5d11ec1a978f154014ecbe0ee05be21bed46d32f830168ebe56f"),
    "arti.tar.gz": (f"https://codeload.github.com/voltrevo/arti/tar.gz/{ARTI}",
                    "06d3f01491ad287bff5b29b53962ef6a1c0b9901b71da687a36f3ef11a87d14e"),
    "snowflake.zip": (f"https://proxy.golang.org/{SNOWFLAKE}/@v/{VERSION}.zip",
                      "1b53122fbd89ab238fe1db98eaf5f53df529bb87910d90b3c695de864199b6b2"),
}


def run(*args, cwd, env=None):
    subprocess.run(args, cwd=cwd, env=env, check=True)


def output(*args, cwd, env=None):
    return subprocess.check_output(args, cwd=cwd, env=env, text=True)


def archives(temp, cache):
    result = {}
    for name, (url, digest) in ARCHIVES.items():
        cached = cache / name if cache else None
        item = cached if cached and cached.is_file() else temp / name
        if item != cached:
            with urlopen(url, timeout=90) as response, item.open("wb") as dest:
                shutil.copyfileobj(response, dest)
        if hashlib.sha256(item.read_bytes()).hexdigest() != digest:
            raise ValueError(f"incorrect source archive digest for {name}")
        result[name] = item
    return result


def rust_tree(archive, revision, temp, name):
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(temp, filter="data")
    (temp / f"{name}-{revision}").rename(temp / name)
    return temp / name


def cargo_source(archive, temp):
    source = rust_tree(archive, TOR_JS, temp, "tor-js")
    run("patch", "--batch", "--fuzz=0", "-p1", "-i", str(SOURCE / "arti-phone.patch"), cwd=source)
    # This build uses just the browser crate. Removing the native gateway
    # workspace also removes its KPS transports and git patches from resolution.
    (source / "Cargo.toml").write_text(
        '[workspace]\nresolver="2"\nmembers=["crates/tor-js-wasm"]\n'
        '[profile.release]\nlto="thin"\nopt-level="s"\nstrip="debuginfo"\n'
    )
    crate = source / "crates/tor-js-wasm"
    path = crate / "Cargo.toml"
    manifest = path.read_text()
    upstream = f'git = "https://github.com/voltrevo/arti", rev = "{ARTI}"'
    for dep, spec in tomllib.loads(manifest)["dependencies"].items():
        if isinstance(spec, dict) and spec.get("git") == "https://github.com/voltrevo/arti":
            if spec.get("rev") != ARTI:
                raise ValueError(f"unexpected Arti dependency revision for {dep}")
            manifest = manifest.replace(f"{dep} = {{ {upstream}", f'{dep} = {{ path = "../../../arti/crates/{dep}"')
    if upstream in manifest:
        raise ValueError("unresolved Arti source")
    path.write_text(manifest)
    # The upstream build script asks git for its revision and time. This tree
    # comes from verified archives; embed their source pin directly.
    (crate / "build.rs").write_text(
        'fn main() {\n'
        '    println!("cargo:rustc-env=TOR_JS_VERSION={}", env!("CARGO_PKG_VERSION"));\n'
        f'    println!("cargo:rustc-env=TOR_JS_GIT_INFO={TOR_JS}");\n'
        '}\n'
    )
    return source, crate


def validate_lock(source, upstream):
    locked = tomllib.loads((source / "Cargo.lock").read_text())["package"]
    original = {(p["name"], p["version"]): p for p in upstream}
    for pkg in locked:
        base = original.get((pkg["name"], pkg["version"]))
        if not base or pkg.get("checksum") != base.get("checksum"):
            raise ValueError(f"dependency differs from upstream lock: {pkg['name']} {pkg['version']}")
        if pkg.get("source") != base.get("source"):
            if pkg.get("source") or not base.get("source", "").endswith("#" + ARTI):
                raise ValueError(f"unexpected dependency source: {pkg['name']}")


def build_go(temp, archive, stage):
    src = temp / "go"
    shutil.copytree(SOURCE / "encapsulation", src / "encapsulation")
    for name in ["bridge.go", "go.mod", "go.sum"]:
        shutil.copyfile(SOURCE / name, src / name)
    with ZipFile(archive) as zipfile:
        base = f"{SNOWFLAKE}@{VERSION}/"
        for name, upstream in [("encapsulation.go", "common/encapsulation/encapsulation.go"), ("LICENSE", "LICENSE")]:
            if (src / "encapsulation" / name).read_bytes() != zipfile.read(base + upstream):
                raise ValueError(f"vendored Snowflake {name} differs from the pinned archive")
    shutil.copyfile(src / "encapsulation/LICENSE", stage / "licenses/Snowflake-LICENSE")
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOOS="js", GOARCH="wasm", CGO_ENABLED="0")
    go_env = json.loads(output("go", "env", "-json", "GOROOT", "GOVERSION", cwd=src, env=env))
    if go_env["GOVERSION"] != "go1.26.8":
        raise ValueError("the Snowflake carrier requires Go 1.26.8")
    goroot = Path(go_env["GOROOT"])
    run("go", "build", "-mod=readonly", "-tags", "purego", "-trimpath", "-ldflags=-s -w",
        "-o", stage / "sock.wasm", ".", cwd=src, env=env)
    shutil.copyfile(goroot / "lib/wasm/wasm_exec.js", stage / "wasm_exec.js")
    license_file = goroot / "LICENSE"
    if not license_file.is_file():
        license_file = Path("/usr/share/doc/golang-1.26-go/copyright")
    shutil.copyfile(license_file, stage / "licenses/Go-LICENSE")
    modules = output("go", "list", "-deps", "-mod=readonly", "-f",
                     '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}',
                     ".", cwd=src, env=env)
    return [line.split(" ", 2) for line in sorted(set(modules.splitlines())) if line.strip()]


def write_notices(stage, rust, go, source, arti):
    dest = stage / "licenses"
    rows = []
    for pkg in rust:
        directory = Path(pkg["manifest_path"]).parent
        if directory.is_relative_to(arti):
            directory = arti
        elif directory.is_relative_to(source):
            directory = source
        rows.append((pkg["name"], pkg["version"], directory, pkg.get("license") or "",
                     pkg.get("license_file")))
    rows.extend((name, version, Path(directory), "", None) for name, version, directory in go)
    lines = []
    for name, version, directory, spdx, license_file in sorted(rows):
        files = [p for p in directory.iterdir() if p.is_file() and
                 p.name.lower().startswith(("license", "licence", "copying", "notice", "copyright", "unlicense"))]
        for sub in ("licenses", "LICENSES"):
            if (directory / sub).is_dir():
                files += [p for p in (directory / sub).rglob("*") if p.is_file()]
        if license_file and (directory / license_file).is_file():
            files.append(directory / license_file)
        refs = []
        for file in sorted(set(files)):
            data = file.read_bytes()
            ref = hashlib.sha256(data).hexdigest() + ".txt"
            if not (dest / ref).is_file():
                (dest / ref).write_bytes(data)
            refs.append(ref)
        if not refs and not spdx:
            raise ValueError(f"missing licensing information for {name} {version}")
        lines.append(f"{name} {version} {spdx} {' '.join(refs)}")
    (dest / "DEPENDENCIES").write_text("\n".join(lines) + "\n")
    shutil.copyfile(SOURCE / "NOTICE", dest / "NOTICE")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=HERE.parent / "target/tor-pkg")
    parser.add_argument("--archives", type=Path, help="reuse downloaded, digest-verified source archives")
    args = parser.parse_args()
    out = args.out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="i2phone-tor-build-") as tmp:
        temp = Path(tmp)
        stage = temp / "pkg"
        (stage / "licenses").mkdir(parents=True)
        inputs = archives(temp, args.archives)
        arti = rust_tree(inputs["arti.tar.gz"], ARTI, temp, "arti")
        source, crate = cargo_source(inputs["tor-js.tar.gz"], temp)
        upstream = tomllib.loads((source / "Cargo.lock").read_text())["package"]
        # Cargo drops the native workspace members from the original lock.
        # Check every selected version and checksum against that original.
        meta = json.loads(output("cargo", "metadata", "--format-version=1", "--filter-platform",
                                 "wasm32-unknown-unknown", cwd=source))
        validate_lock(source, upstream)
        rust_env = os.environ.copy()
        if "CARGO_ENCODED_RUSTFLAGS" in rust_env:
            flags = list(filter(None, rust_env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")))
        else:
            flags = shlex.split(rust_env.get("RUSTFLAGS", ""))
        cargo_home = Path(rust_env.get("CARGO_HOME", Path.home() / ".cargo")).resolve()
        flags += [f"--remap-path-prefix={temp}=/i2phone-tor",
                  f"--remap-path-prefix={cargo_home / 'registry'}=/cargo-registry"]
        rust_env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
        run("wasm-pack", "build", "--target", "web", "--release", "--no-opt", "--out-dir", stage,
            "--out-name", "tor_js", "--no-pack", "--no-typescript", crate, "--locked",
            cwd=source, env=rust_env)
        (stage / "licenses").mkdir(exist_ok=True)
        go = build_go(temp, inputs["snowflake.zip"], stage)
        write_notices(stage, meta["packages"], go, source, arti)
        shutil.copyfile(SOURCE / "snow-client.js", stage / "snow-client.js")
        out.mkdir(parents=True, exist_ok=True)
        for name in ("snow-client.js", "tor_js.js", "tor_js_bg.wasm", "sock.wasm", "wasm_exec.js", "licenses"):
            item = stage / name
            if item.is_dir():
                shutil.copytree(item, out / name, dirs_exist_ok=True)
            else:
                shutil.copyfile(item, out / name)
        print(f"Built Tor client {TOR_JS} and Arti {ARTI} in {out}")


if __name__ == "__main__":
    main()
