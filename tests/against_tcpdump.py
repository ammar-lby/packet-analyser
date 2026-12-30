"""Checks ports, flags, windows and payload sizes against tcpdump's reading of the same capture."""
import re
import subprocess

CAPTURE = "tests/captures/lan.pcap"
FLAGS = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", ".": "ACK", "U": "URG", "E": "ECE", "W": "CWR"}


def run(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def from_tcpdump():
    text = run("tcpdump", "-nn", "-r", CAPTURE)
    tcp = re.compile(r"IP (\S+)\.(\d+) > (\S+)\.(\d+): Flags \[(.+?)\], .*?win (\d+).*?length (\d+)")
    udp = re.compile(r"IP (\S+)\.(\d+) > (\S+)\.(\d+): UDP, .*?length (\d+)")
    for line in text.splitlines():
        if m := tcp.search(line):
            src, sport, dst, dport, flags, win, size = m.groups()
            yield "TCP", src, sport, dst, dport, {FLAGS[f] for f in flags}, win, size
        elif m := udp.search(line):
            yield "UDP", *m.groups()


def from_analyser():
    ip = re.compile(r"IPv4 +(\S+) -> (\S+)")
    tcp = re.compile(r"TCP +(\d+) -> (\d+)  \[(.*?)\].*win (\d+)  payload (\d+)")
    udp = re.compile(r"UDP +(\d+) -> (\d+)  payload (\d+)")
    for block in run("build/analyser", "-r", CAPTURE).split("\n\n"):
        if m := tcp.search(block):
            src, dst = ip.search(block).groups()
            sport, dport, flags, win, size = m.groups()
            yield "TCP", src, sport, dst, dport, set(flags.split(", ")), win, size
        elif m := udp.search(block):
            src, dst = ip.search(block).groups()
            sport, dport, size = m.groups()
            yield "UDP", src, sport, dst, dport, size


expected, actual = list(from_tcpdump()), list(from_analyser())
assert expected, "tcpdump decoded nothing"
for theirs, ours in zip(expected, actual):
    assert theirs == ours, f"tcpdump says {theirs}, we say {ours}"
assert len(expected) == len(actual), f"{len(actual)} packets, tcpdump has {len(expected)}"
print(f"ok    agrees with tcpdump on {len(actual)} TCP and UDP packets")
