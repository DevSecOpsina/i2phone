"""Append only the gateway's public listeners to Rocky's existing IPv4 iptables policy."""
import ipaddress
import os
from pathlib import Path
import subprocess
import tempfile

ip = os.environ.get("PBX_IP", "").strip()
if not ip:
    raise SystemExit("missing required environment variable PBX_IP")
ipaddress.IPv4Address(ip)

rules = [
    ["-d", f"{ip}/32", "-p", protocol, "--dport", str(port), "-j", "ACCEPT"]
    for protocol, port in (("tcp", 80), ("tcp", 443), ("tcp", 27769), ("udp", 27769))
]
obsolete_rules = [["-d", f"{ip}/32", "-p", "tcp", "--dport", "8443", "-j", "ACCEPT"]]
path = Path("/etc/sysconfig/iptables")
original = path.read_text()
head, separator, tail = original.partition("*filter\n")
if not separator:
    raise SystemExit("missing IPv4 filter table")
table, commit, rest = tail.partition("COMMIT")
if not commit:
    raise SystemExit("incomplete IPv4 filter table")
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
for old_rule in obsolete_rules:
    while subprocess.run(["iptables", "-w", "-C", "INPUT", *old_rule], stderr=subprocess.DEVNULL).returncode == 0:
        subprocess.run(["iptables", "-w", "-D", "INPUT", *old_rule], check=True)
for rule in rules:
    if subprocess.run(["iptables", "-w", "-C", "INPUT", *rule], stderr=subprocess.DEVNULL).returncode:
        subprocess.run(["iptables", "-w", "-A", "INPUT", *rule], check=True)
