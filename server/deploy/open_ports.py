"""Apply the gateway's role to its own listeners in Rocky's IPv4 iptables policy."""
import ipaddress
import os
from pathlib import Path
import subprocess
import tempfile

ip = os.environ.get("PBX_IP", "").strip()
if not ip:
    raise SystemExit("missing required environment variable PBX_IP")
ipaddress.IPv4Address(ip)

ports = [("udp", 27769)]
obsolete_rules = []
receive_only = Path("/etc/i2phone/receive-only").is_file()
# Refuse only new inbound TCP connections, including on an upgraded host that
# still has an active router with its old published address. Existing tunnels drain.
deny_new_ntcp2 = ["-d", f"{ip}/32", "-p", "tcp", "--dport", "27769", "-m", "conntrack",
                  "--ctstate", "NEW", "-m", "comment", "--comment", "i2phone-receive-only",
                  "-j", "REJECT", "--reject-with", "tcp-reset"]
if not receive_only:
    ports[:0] = [("tcp", 80), ("tcp", 443), ("tcp", 27769)]
    obsolete_rules = [deny_new_ntcp2, ["-d", f"{ip}/32", "-p", "tcp", "--dport", "8443", "-j", "ACCEPT"]]
rules = [
    ["-d", f"{ip}/32", "-p", protocol, "--dport", str(port), "-j", "ACCEPT"]
    for protocol, port in ports
]
path = Path("/etc/sysconfig/iptables")
original = path.read_text()
head, separator, tail = original.partition("*filter\n")
if not separator:
    raise SystemExit("missing IPv4 filter table")
table, commit, rest = tail.partition("COMMIT")
if not commit:
    raise SystemExit("incomplete IPv4 filter table")
if receive_only:
    line = "-A INPUT " + " ".join(deny_new_ntcp2)
    lines = [existing for existing in table.splitlines() if existing != line]
    before_rules = next((i for i, existing in enumerate(lines) if existing.startswith("-A ")), len(lines))
    lines.insert(before_rules, line)
    table = "\n".join(lines) + "\n"
for old_rule in obsolete_rules:
    old_line = "-A INPUT " + " ".join(old_rule)
    lines = [line for line in table.splitlines() if line != old_line]
    table = "\n".join(lines) + ("\n" if lines else "")
for rule in rules:
    line = "-A INPUT " + " ".join(rule)
    if line not in table.splitlines():
        table += line + "\n"
new = head + separator + table + commit + rest
if original != new:
    subprocess.run(["iptables-restore", "--test"], input=new, text=True, check=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as staged:
        staged.write(new)
    os.replace(staged.name, path)
if receive_only and subprocess.run(["iptables", "-w", "-C", "INPUT", *deny_new_ntcp2], stderr=subprocess.DEVNULL).returncode:
    subprocess.run(["iptables", "-w", "-I", "INPUT", "1", *deny_new_ntcp2], check=True)
for old_rule in obsolete_rules:
    while subprocess.run(["iptables", "-w", "-C", "INPUT", *old_rule], stderr=subprocess.DEVNULL).returncode == 0:
        subprocess.run(["iptables", "-w", "-D", "INPUT", *old_rule], check=True)
for rule in rules:
    if subprocess.run(["iptables", "-w", "-C", "INPUT", *rule], stderr=subprocess.DEVNULL).returncode:
        subprocess.run(["iptables", "-w", "-A", "INPUT", *rule], check=True)
