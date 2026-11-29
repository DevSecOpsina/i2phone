"""Enable billing on an existing i2phone PBX after deploy_pbx.sh."""
from contextlib import ExitStack
from pathlib import Path
import os
import pwd
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from configure_pbx import BASE, ETC, FS, Console, provider


def systemctl(*args):
    subprocess.run(["systemctl", *args], check=True)


def load_json_cdr(fs):
    reply = fs.api("load mod_json_cdr")
    lines = [line.strip() for line in reply.splitlines() if line.strip()]
    if not lines or lines[-1] != "+OK" or any(line.startswith("-ERR") for line in lines):
        mod_dir = fs.api("global_getvar mod_dir")
        module = Path(mod_dir) / "mod_json_cdr.so"
        hint = ""
        if module.is_absolute():
            hint = f" ({module}: {'present' if module.is_file() else 'missing'})"
        raise RuntimeError(f"FreeSWITCH load mod_json_cdr{hint}: {reply or '(empty response)'}")


def with_module(original):
    tree = ET.fromstring(original)
    modules = tree.find(".//modules")
    if modules is None:
        raise ValueError("Unknown modules.conf.xml structure")
    if modules.find("load[@module='mod_json_cdr']") is not None:
        return original
    closing = b"</modules>"
    if original.count(closing) != 1:
        raise ValueError("Cannot identify modules list")
    updated = original.replace(closing, b'  <load module="mod_json_cdr"/>\n  </modules>')
    if ET.fromstring(updated).find(".//modules/load[@module='mod_json_cdr']") is None:
        raise ValueError("Could not enable mod_json_cdr")
    return updated


def install(path, data, mode=0o644):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(data)
            tmp.flush()
            if path.exists():
                st = path.stat()
                os.fchown(tmp.fileno(), st.st_uid, st.st_gid)
                mode = st.st_mode & 0o777
            os.fchmod(tmp.fileno(), mode)
            os.replace(name, path)
        finally:
            name.unlink(missing_ok=True)


def enable():
    src = BASE / "deploy"
    cfg = FS / "autoload_configs"
    cdr, modules = cfg / "json_cdr.conf.xml", cfg / "modules.conf.xml"
    spool = Path("/var/lib/i2phone-billing/cdr")
    target = (src / "json_cdr.conf.xml").read_bytes()
    original = cdr.read_bytes() if cdr.exists() else None
    changes = {cdr: target, modules: with_module(modules.read_bytes())}
    for unit in ("i2phone-billing.service", "i2phone-billing.timer"):
        changes[Path("/etc/systemd/system") / unit] = (src / unit).read_bytes()
    if "i2phone_provider_call=true" not in (FS / "dialplan/default/01_outbound_provider.xml").read_text():
        raise SystemExit("Deploy the updated gateway and dialplan first.")
    systemctl("is-active", "--quiet", "i2phone-server")
    pid = int(subprocess.check_output(["systemctl", "show", "freeswitch", "-p", "MainPID", "--value"]))
    status = Path(f"/proc/{pid}/status").read_text().splitlines()
    uid = int(next(s for s in status if s.startswith("Uid:")).split()[2])
    account = pwd.getpwnam("freeswitch")
    if uid != account.pw_uid:
        raise SystemExit("FreeSWITCH identity differs from the billing unit; review service user.")
    with Console() as fs:
        provider(fs)
        loaded = fs.api("module_exists mod_json_cdr")
        if loaded not in ("true", "false"):
            raise RuntimeError("Cannot determine module state")
        enabled = ET.fromstring(modules.read_bytes()).find(".//modules/load[@module='mod_json_cdr']") is not None
        if (loaded == "true" or enabled) and original != target:
            raise SystemExit("Existing JSON CDR configuration in use; preserve its consumer and feed a dedicated billing spool.")
        if original != target and spool.exists() and any(spool.iterdir()):
            raise SystemExit("Billing spool already contains files; inspect before adopting it.")
        for directory in (spool.parent, spool):
            directory.mkdir(mode=0o700, exist_ok=True)
            os.chown(directory, uid, account.pw_gid)
            directory.chmod(0o700)
        backup = Path(tempfile.mkdtemp(prefix="billing-backup-", dir=ETC))
        print(f"Configuration backup: {backup}", flush=True)
        timer = "i2phone-billing.timer"
        def previous_state(command):
            return subprocess.run(["systemctl", command, "--quiet", timer], stderr=subprocess.DEVNULL, check=False).returncode == 0
        was_enabled = previous_state("is-enabled")
        was_active = previous_state("is-active")
        with ExitStack() as undo:
            undo.callback(systemctl, "daemon-reload")
            undo.callback(fs.api, "reloadxml")
            for dest, data in changes.items():
                if dest.exists():
                    if dest.read_bytes() == data:
                        continue
                    saved = backup / dest.name
                    shutil.copy2(dest, saved)
                    undo.callback(install, dest, saved.read_bytes())
                else:
                    undo.callback(dest.unlink, missing_ok=True)
                install(dest, data)
            if "+OK" not in fs.api("reloadxml"):
                raise RuntimeError("FreeSWITCH declined reloadxml")
            if loaded == "false":
                load_json_cdr(fs)
                undo.callback(fs.api, "unload mod_json_cdr")
            if fs.api("module_exists mod_json_cdr") != "true":
                raise RuntimeError("JSON CDR module is not loaded")
            provider(fs)
            systemctl("daemon-reload")
            systemctl("start", "i2phone-billing.service")
            if not was_enabled:
                undo.callback(systemctl, "disable", timer)
            if not was_active:
                undo.callback(systemctl, "stop", timer)
            systemctl("enable", "--now", timer)
            systemctl("is-active", "--quiet", timer)
            undo.pop_all()
        print("Billing timer active; importer ran successfully; JSON CDR loaded; SIP provider REGED/UP.")


if __name__ == "__main__":
    enable()
