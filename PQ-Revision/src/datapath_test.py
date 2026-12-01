"""Data-path test of the patched tunnel server, no client TUN needed.
A scripted client logs in, gets its tunnel IP, sends real IPv4/UDP packets through the
tunnel to a UDP echo socket on the server's TUN address, and checks the echoes come back.
Three sessions in a row check that each new session gets the traffic, not a stale thread.
Run by datapath_check.sh (src/ dir):  python datapath_test.py <set dir> <port> <server tun ip> [off|both]"""
import socket, ssl, struct, sys, threading, time
sys.path.insert(0, ".")
from common import packet
import pq_tls

d, port, srv_ip = sys.argv[1], int(sys.argv[2]), sys.argv[3]
mode = sys.argv[4] if len(sys.argv) > 4 else "off"


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def ipv4_udp(src, dst, sport, dport, data):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", csum(hdr)) + hdr[12:]
    return b"\x00\x00\x08\x00" + hdr + udp          # TUN packet-info header + IPv4


def echo_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((srv_ip, 9999))
    while True:
        data, addr = s.recvfrom(2048)
        s.sendto(b"echo-" + data, addr)


class Framed:
    def __init__(self, tls):
        self.tls, self.buf = tls, b""

    def next(self, timeout=3):
        self.tls.settimeout(timeout)
        while True:
            if len(self.buf) > packet.Packet.get_header_length():
                n = packet.Packet.get_total_length(bytearray(self.buf))
                if len(self.buf) >= n:
                    p, self.buf = self.buf[:n], self.buf[n:]
                    return bytearray(p)
            c = self.tls.recv(65536)
            if not c:
                raise ConnectionError("closed")
            self.buf += c


def session(k):
    raw = socket.create_connection(("127.0.0.1", port))
    rest = b""
    if mode == "off":
        ctx = pq_tls.client_context(d + "/ca.pem", d + "/client.pem", d + "/client.key", check_hostname=False)
        tls = ctx.wrap_socket(raw, server_hostname="strangebit.com")
        pq_tls.enforce_group(tls)
    else:                      # hybrid certificate + PQ proof of possession, as client_pq.py does
        import hybrid_tls
        ep = hybrid_tls.Endpoint(None, "client", cert=d + "/client.pem", key=d + "/client.key",
                                 pqkey=d + "/client.pqkey", ca=d + "/ca.pem")
        tls = hybrid_tls.client_ctx(ep, mode).wrap_socket(raw, server_hostname="strangebit.com")
        pq_tls.enforce_group(tls)
        out, rest, _, _ = hybrid_tls.client_hybrid(tls, ep, mode, "strict", "strangebit.com",
                                                   tls.sendall, lambda: tls.recv(65536))
        assert out == "hybrid", out
    a = packet.AuthenticationPacket()
    a.set_username(bytearray(b"dmitriy"))
    a.set_password(bytearray(b"test"))
    tls.sendall(a.get_buffer())
    f = Framed(tls)
    f.buf = rest
    ack = f.next()
    assert packet.Packet(ack).get_type() == packet.PACKET_TYPE_ACK, "no ACK"
    cfg = packet.ConfigurationPacket(f.next())
    my_ip = bytes(cfg.get_ipv4_address()).decode().strip("\0")
    got = 0
    for i in range(5):
        msg = b"s%d-p%d" % (k, i)
        dp = packet.DataPacket()
        dp.set_payload(bytearray(ipv4_udp(my_ip, srv_ip, 40000 + k, 9999, msg)))
        tls.sendall(dp.get_buffer())
        deadline = time.time() + 3
        while time.time() < deadline:
            p = f.next()
            if packet.Packet(p).get_type() != packet.PACKET_TYPE_DATA:
                continue
            pl = bytes(packet.DataPacket(p).get_payload())
            if pl.endswith(b"echo-" + msg):
                got += 1
                break
    info = "%s %s, auth %s" % (tls.version(), pq_tls.negotiated_group(tls), mode)
    tls.close()
    print("session %d (%s): tunnel ip %s, %d/5 UDP echoes returned through the tunnel" % (k, info, my_ip, got))
    return got == 5


threading.Thread(target=echo_server, daemon=True).start()
time.sleep(0.3)
ok = all([session(k) for k in range(3)])
print("DATA PATH", "PASSED" if ok else "FAILED")
sys.exit(0 if ok else 1)
