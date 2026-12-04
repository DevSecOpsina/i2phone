"""Build the pinned Emissary browser runtime and its JavaScript bindings."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = "https://github.com/gluckdev/gipny-i2p.git"
REVISION = "fafd5b9bcdfb0e3005752d975a786ad32e847be5"
ROUTER_PATCHES = (
    "ygg-transport.patch", "phone-pool.patch", "phone-routing.patch", "sam-streams.patch",
    "hybrid-transport.patch", "hybrid-inbound.patch", "hybrid-outbound.patch", "phone-frames.patch",
)


def main():
    with tempfile.TemporaryDirectory(prefix="i2phone-router-") as directory:
        source = Path(directory)
        git = ["git", "-C", directory]
        subprocess.run([*git, "init", "--quiet"], check=True)
        subprocess.run([*git, "fetch", "--quiet", "--depth=1", REPOSITORY, REVISION], check=True)
        subprocess.run([*git, "checkout", "--quiet", "--detach", REVISION], check=True)
        router = source / "browser-router"
        subprocess.run(["python3", "scripts/prepare_emissary.py"], cwd=router, check=True)
        for patch in ["one-hop.patch", "idle-streams.patch", "raw-backpressure.patch"]:
            subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i",
                            str(ROOT / "scripts/router" / patch)], cwd=router, check=True)
        # Add the phone entry point to the pinned network module, where the
        # Emissary ClientIdentity and BrowserNetwork types are already imported.
        with (router / "src/network.rs").open("a") as network:
            network.write("\n" + (ROOT / "scripts/router/phone-network.rs").read_text())
        for patch in ROUTER_PATCHES:
            subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i",
                            str(ROOT / "scripts/router" / patch)], cwd=router, check=True)
        subprocess.run(["wasm-pack", "build", "--target", "web", "--release",
                        "--out-name", "i2phone_router", "--out-dir", str(ROOT / "target/browser-router-pkg"), "--locked"],
                       cwd=router, check=True)


if __name__ == "__main__":
    main()
