"""Offline test of the firmware packet code, using a local TLS MemoryBIO."""
import ctypes as c
from pathlib import Path
import ssl
import struct
import subprocess
import tempfile
import random

root = Path(__file__).resolve().parents[1]
tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
lib = Path(tmp.name) / "packets.dll"
subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-shared",
                "main/packet.c", "main/desync_tls.c", "-o", str(lib)], cwd=root, check=True)
dll = c.CDLL(str(lib))


class Plan(c.Structure):
    _fields_ = [("header", c.c_size_t), ("cut", c.c_size_t), ("video", c.c_size_t), ("domain_cut", c.c_size_t)]


dll.inspect_packet.argtypes = [c.c_char_p, c.c_size_t, c.c_uint]
dll.inspect_packet.restype = Plan
dll.make_segments.argtypes = [c.c_char_p, c.c_size_t, Plan, c.c_void_p, c.c_void_p]
dll.make_segments.restype = None
dll.udp443.argtypes = [c.c_char_p, c.c_size_t]


def hello(name):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    out = ssl.MemoryBIO()
    obj = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        obj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def checksum(data):
    data += bytes(len(data) % 2)
    s = sum(v[0] for v in struct.iter_unpack("!H", data))
    while s > 65535:
        s = (s >> 16) + (s & 65535)
    return 65535 - s


def pseudo(ip):
    return ip[12:20] + struct.pack("!HH", 6, len(ip)-20) + ip[20:]


def packet(data, opts=b"", port=443, frag=0):
    t = struct.pack("!HHIIBBHHH", 50000, port, 0xfffffff0, 100,
                    (20+len(opts))*4, 24, 8192, 0, 0) + opts + data
    ip = struct.pack("!BBHHHBBHII", 69, 0, 20+len(t), 1, frag, 64, 6, 0,
                     0xc0a80402, 0xc6336401)
    raw = bytearray(ip+t)
    struct.pack_into("!H", raw, 10, checksum(ip))
    struct.pack_into("!H", raw, 36, checksum(pseudo(raw)))
    return bytes(raw)


def inspect(p, mode=1):
    return dll.inspect_packet(p, len(p), mode)


for name in ["www.youtube.com", "R2.googlevideo.com","rr2---sn-abcdefghijklmnopqrstuvwxyz.googlevideo.com", "i.ytimg.com", "youtubei.googleapis.com"]:
    data = hello(name)
    for mode in [1, 2, 3]:
        for opts in [b"", bytes.fromhex("0101080a0102030405060708")]:
            p = packet(data, opts)
            plan = inspect(p, mode)
            h, k = plan.header, plan.cut
            assert plan.video == int(name.endswith("googlevideo.com"))
            if plan.video:
                assert data[plan.domain_cut-6:plan.domain_cut+9].lower()==b"googlevideo.com"
            assert h == 40 + len(opts)
            assert k == data.index(name.encode()) + (1 if mode == 1 else len(name)//2)
            a, b = c.create_string_buffer(h+k), c.create_string_buffer(len(p)-k)
            dll.make_segments(p, len(p), plan, a, b)
            a, b = a.raw, b.raw
            assert a[h:] + b[h:] == data
            assert (a[33], b[33]) == (16, 24)
            assert int.from_bytes(b[24:28], "big") == (0xfffffff0+k) % 2**32
            for part in [a, b]:
                assert len(part) == int.from_bytes(part[2:4], "big")
                assert checksum(part[:20]) == checksum(pseudo(part)) == 0
                assert part[40:h] == opts
    assert not inspect(p, 0).cut
    assert not inspect(packet(data, port=444)).cut
    assert not inspect(packet(data, frag=8192)).cut
    assert not inspect(p[:-1]+bytes([p[-1]^1])).cut
    for i in range(len(p)):
        assert not inspect(p[:i]).cut

for name in ["notyoutube.com", "youtube.com.example.org", "example.org", "google.com"]:
    assert not inspect(packet(hello(name))).cut

u = bytearray(packet(b"")[:28])
u[2:4] = b"\x00\x1c"
u[9] = 17
u[24:26] = b"\0\x08"
assert dll.udp443(bytes(u), 28)
u[23] ^= 1
assert not dll.udp443(bytes(u), 28)
rng = random.Random(42)
original = hello('youtube.com')
for i in range(1000):
    data = bytearray(original)
    data[rng.randrange(len(data))] ^= rng.randrange(1,256)
    p = packet(data)
    plan = inspect(p)
    assert not plan.cut or 0 < plan.cut < len(data)
print("PASS: TLS/SNI, split, seq wrap, PSH, IP/TCP checksums, UDP, exclusions, truncation, mutations")



