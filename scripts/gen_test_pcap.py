#!/usr/bin/env python3
"""Generate a classic pcap with Ethernet/IPv4/UDP DNS traffic for testing
DNS Sentinel's pcap analyzer: 2 queries + 2 responses on port 53."""
import struct, sys

def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF

def dns_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\0"

def dns_query(txid: int, qname: str, qtype: int) -> bytes:
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + dns_name(qname) + struct.pack("!HH", qtype, 1)

def dns_response(txid: int, qname: str, qtype: int, ip: str, ttl=300) -> bytes:
    q = dns_name(qname) + struct.pack("!HH", qtype, 1)
    rdata = bytes([int(x) for x in ip.split(".")])
    rr = dns_name(qname) + struct.pack("!HHIH", qtype, 1, ttl, 4) + rdata
    return struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0) + q + rr

def udp_packet(src_ip, dst_ip, sport, dport, payload: bytes) -> bytes:
    src = bytes([int(x) for x in src_ip.split(".")])
    dst = bytes([int(x) for x in dst_ip.split(".")])
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    total = 20 + len(udp)
    ip = struct.pack("!BBHHHBBH", 0x45, 0, total, 0x1234, 0x4000, 64, 17, 0) + src + dst
    ip = ip[:10] + struct.pack("!H", ip_checksum(ip)) + ip[12:]
    return ip + udp

def ethernet(payload: bytes) -> bytes:
    return bytes.fromhex("001122334455") + bytes.fromhex("66778899aabb") + struct.pack("!H", 0x0800) + payload

def pcap_file(packets):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)  # little-endian, microsecond
    ts = 1700000000
    for i, p in enumerate(packets):
        out += struct.pack("<IIII", ts, i * 1000, len(p), len(p)) + p
    return out

pkts = [
    ethernet(udp_packet("192.168.1.10", "1.1.1.1", 5353, 53, dns_query(0x1234, "example.com", 1))),
    ethernet(udp_packet("1.1.1.1", "192.168.1.10", 53, 5353, dns_response(0x1234, "example.com", 1, "93.184.216.34"))),
    ethernet(udp_packet("192.168.1.10", "1.1.1.1", 5354, 53, dns_query(0x5678, "test.example.org", 1))),
    ethernet(udp_packet("1.1.1.1", "192.168.1.10", 53, 5354, dns_response(0x5678, "test.example.org", 1, "93.184.215.14"))),
    ethernet(udp_packet("192.168.1.10", "1.1.1.1", 5355, 9999, b"not-dns")),  # noise packet on non-DNS port
]
open(sys.argv[1], "wb").write(pcap_file(pkts))
print("wrote", sys.argv[1], "packets:", len(pkts))
