"""Generate one synthetic Ethernet frame locally for the evidence viewer."""
from pathlib import Path
import struct
from datetime import datetime

def checksum(data):
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535

addresses = bytes([192, 0, 2, 45, 192, 0, 2, 10])
tcp = bytearray(struct.pack("!HHIIHHHH", 50200, 22, 1000, 0, 0x5002, 8192, 0, 0))
tcp[16:18] = struct.pack("!H", checksum(addresses + bytes([0, 6, 0, 20]) + tcp))
ip = bytearray(struct.pack("!BBHHHBBH", 0x45, 0, 40, 1, 0, 64, 6, 0) + addresses)
ip[10:12] = struct.pack("!H", checksum(ip))
frame = bytes.fromhex("0200000000100200000000450800") + ip + tcp + bytes(6)
header = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
stamp = int(datetime.fromisoformat("2026-12-08T10:00:00+00:00").timestamp())
record = struct.pack("<IIII", stamp, 0, len(frame), len(frame))
Path(__file__).with_name("ssh-session-start.pcap").write_bytes(header + record + frame)
