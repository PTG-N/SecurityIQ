# Local pilot CI only: one DNS A query over UDP; prints the first address,
# or RCODE=<n> / NOANSWER. Usage: python3 dnsq.py <name> [server] [port]
import random
import socket
import struct
import sys

name = sys.argv[1]
server = sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1"
port = int(sys.argv[3]) if len(sys.argv) > 3 else 53
qid = random.randint(0, 65535)
q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
q += b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.sendto(q, (server, port))
r, _ = s.recvfrom(65535)
rid, flags, qd, an = struct.unpack(">HHHH", r[:8])
if rid != qid:
    print("BADID")
    sys.exit(2)
if flags & 0xF:
    print("RCODE=%d" % (flags & 0xF))
    sys.exit(0)
off = len(q)
for _ in range(an):
    if r[off] & 0xC0 == 0xC0:
        off += 2
    else:
        while r[off] != 0:
            off += r[off] + 1
        off += 1
    rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", r[off:off + 10])
    off += 10
    if rtype == 1:
        print(".".join(str(b) for b in r[off:off + 4]))
        sys.exit(0)
    off += rdlen
print("NOANSWER")
