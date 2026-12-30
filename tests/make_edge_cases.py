"""Writes tests/captures/edge_cases.pcap: valid but unusual frames, then malformed ones."""
import struct

ETH = bytes.fromhex("020000000002 020000000001")
A, B = bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])


def eth(payload, ethertype=0x0800):
    return ETH + struct.pack("!H", ethertype) + payload


def ipv4(payload, proto=6, version=4, ihl=5, total_len=None, fragment=0, options=b""):
    if total_len is None:
        total_len = 20 + len(options) + len(payload)
    return struct.pack("!BBHHHBBH4s4s", version << 4 | ihl, 0, total_len, 1, fragment, 64, proto, 0, A, B) + options + payload


def tcp(flags=0x02, offset=5, payload=b""):
    return struct.pack("!HHIIBBHHH", 1000, 80, 1, 2, offset << 4, flags, 512, 0, 0) + payload


def udp(payload=b"", length=None):
    return struct.pack("!HHHH", 1000, 53, 8 + len(payload) if length is None else length, 0) + payload


FRAMES = [
    # valid
    eth(ipv4(tcp(flags=0xFF))),
    eth(ipv4(tcp(flags=0x00))),
    eth(ipv4(tcp())) + bytes(6),  # padded to the 60-byte Ethernet minimum
    eth(ipv4(tcp(payload=b"hi"), ihl=6, options=bytes(4))),
    eth(ipv4(udp(b"query"), proto=17)),
    eth(ipv4(bytes(8), proto=1)),
    eth(bytes(40), ethertype=0x86DD),
    eth(ipv4(tcp(), fragment=100)),
    # malformed
    b"",
    ETH,
    eth(b""),
    eth(ipv4(b"")[:19]),
    eth(ipv4(tcp(), version=6)),
    eth(ipv4(tcp(), ihl=4)),
    eth(ipv4(tcp(), total_len=10)),
    eth(ipv4(b"", ihl=15, total_len=60)),
    eth(ipv4(tcp()[:19])),
    eth(ipv4(tcp(), total_len=30)),
    eth(ipv4(tcp(offset=4))),
    eth(ipv4(tcp(offset=15))),
    eth(ipv4(udp()[:7], proto=17)),
    eth(ipv4(udp(length=7), proto=17)),
    eth(ipv4(udp(length=9), proto=17)),
]

with open("tests/captures/edge_cases.pcap", "wb") as f:
    f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, frame in enumerate(FRAMES):
        f.write(struct.pack("<IIII", i, 123456, len(frame), len(frame)) + frame)
