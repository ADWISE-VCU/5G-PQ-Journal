# client_pq.py - vpn_over_tls client with mutual TLS and per-stage timing.
#
# Same protocol and state machine as the original client.py. Changes:
#   * the client now presents its own certificate (CLIENT_CERT / CLIENT_KEY);
#   * TLS contexts come from pq_tls.py; key-exchange groups and signature
#     algorithms are fixed by the policy file given in OPENSSL_CONF;
#   * every tunnel set-up appends one row to TIMING_LOG.
#
# Run from the src/ directory, exactly like the original:
#   sudo env OPENSSL_CONF=$PWD/hybrid_kex.cnf PQ_LABEL=mldsa44_hybridkex python client/client_pq.py
#
# Benchmark mode (set the tunnel up, write one timing row, exit):
#   sudo env OPENSSL_CONF=... PQ_LABEL=... PQ_EXIT_AFTER_SETUP=1 python client/client_pq.py
#
# The original client/config.py is never edited. Give a separate config file with
# PQ_CLIENT_CONFIG=/path/to/file.py (see client/config_pq.example.py). New keys:
#   "CLIENT_CERT": "./certs/mldsa44/client.pem",
#   "CLIENT_KEY":  "./certs/mldsa44/client.key",
#   "TIMING_LOG":  "client_timing.csv",          (optional)

import atexit
import csv
import os
import socket
import ssl
import struct
import sys
import threading
from time import perf_counter, sleep, time

sys.path.append(os.getcwd())

from common import packet
from common import state
from common import tun
from common import utils
from common import routing
from common import dns

import pq_tls
# PQ_CLIENT_CONFIG or PQ_CONFIG=/path/to/config.py selects another config file. The original config.py is never edited.
_cfg = os.environ.get("PQ_CLIENT_CONFIG") or os.environ.get("PQ_CONFIG")
if _cfg:
    import runpy
    config = runpy.run_path(_cfg)["config"]
else:
    from config import config

TPM_FIELDS = ["tpm_init_ms", "parent_ms", "load_ms", "session_ms", "unseal_ms", "flush_ms", "decrypt_ms",
              "sign_ms", "wipe_ms", "attest_ms"]
TIMING_FIELDS = ["time", "label", "ok", "tcp_ms", "tls_ms", "pq_ms", "auth_ms", "config_ms", "total_ms",
                 "tls", "cipher", "group", "hybrid", "groups", "sigalgs", "error"] + TPM_FIELDS


def dead_peer_detection(sock):
    """Notice a dead peer in about PQ_DEAD_PEER_S seconds (default 10) instead of TCP's many minutes:
    keepalive probes while idle, and TCP_USER_TIMEOUT while data waits unacknowledged."""
    t = max(3, int(os.environ.get("PQ_DEAD_PEER_S", "10")))
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, max(1, t // 2))
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 1)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, max(1, t - t // 2))
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, t * 1000)
    except (OSError, AttributeError):
        pass



def iface_guard(addr, dev, on=True):
    """Weak-host fix. Linux accepts a packet for any local address on any interface, so a LAN host that routes
    the tunnel subnet to this machine could reach services bound to the tunnel address without the tunnel.
    These rules accept packets for the tunnel address only from the tunnel interface (and loopback).
    On by default; PQ_IFACE_GUARD=0 turns it off."""
    import subprocess
    if os.environ.get("PQ_IFACE_GUARD", "1") == "0":
        if on:
            print("interface guard OFF (PQ_IFACE_GUARD=0)", flush=True)
        on = False
    rules = [["INPUT", "-d", addr, "!", "-i", dev, "-j", "DROP"], ["INPUT", "-d", addr, "-i", "lo", "-j", "ACCEPT"]]
    try:
        for r in rules:                                   # remove leftovers (e.g. after a crash)
            while subprocess.run(["iptables", "-w", "-D"] + r, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL).returncode == 0:
                pass
        if on:
            for r in rules:                               # DROP first, then ACCEPT lo above it
                subprocess.run(["iptables", "-w", "-I"] + r, check=True)
            print("interface guard on: %s accepted only on %s and lo" % (addr, dev), flush=True)
    except (OSError, subprocess.CalledProcessError) as e:
        print("WARNING: interface guard not set (%s)" % e, flush=True)


class Client():
    def __init__(self, config):
        self.config = config
        self.label = os.environ.get("PQ_LABEL", config.get("LABEL", ""))
        self.timing_log = config.get("TIMING_LOG", "client_timing.csv")
        self.policy = pq_tls.active_policy()
        self.t = {}
        self.group = ""

        # Environment overrides (used by the test scripts):
        #   PQ_LOCAL_TEST=1      client and server on one PC: do not touch routes or DNS
        #   PQ_CLIENT_CERT/KEY   present a different client certificate
        #   PQ_NO_CLIENT_CERT=1  present no client certificate
        self.local_test = bool(os.environ.get("PQ_LOCAL_TEST"))
        cert = os.environ.get("PQ_CLIENT_CERT", config.get("CLIENT_CERT"))
        key = os.environ.get("PQ_CLIENT_KEY", config.get("CLIENT_KEY"))
        if os.environ.get("PQ_NO_CLIENT_CERT"):
            cert = key = None
        # Hybrid certificates: HYBRID_MODE "off" | "both" | "pq", HYBRID_POLICY "strict" | "permissive",
        # PQ_KEY = client.pqkey. Environment PQ_HYBRID_MODE / PQ_HYBRID_POLICY override config.py.
        self.hybrid_mode = os.environ.get("PQ_HYBRID_MODE", config.get("HYBRID_MODE", "off"))
        self.hybrid_policy = os.environ.get("PQ_HYBRID_POLICY", config.get("HYBRID_POLICY", "strict"))
        self.hybrid = ""
        if self.hybrid_mode != "off":
            import hybrid_tls
            self.hybrid_tls = hybrid_tls
            self.hep = hybrid_tls.Endpoint(None, "client", cert=cert, key=key,
                                           pqkey=os.environ.get("PQ_CLIENT_PQKEY", config.get("PQ_KEY")),
                                           ca=config["CA_CERTIFICATE"])
            self.ctx = hybrid_tls.client_ctx(self.hep, self.hybrid_mode)
        else:
            self.ctx = pq_tls.client_context(config["CA_CERTIFICATE"], cert, key)
        self.buffer_size = config["BUFFER_SIZE"]
        self.default_gw = config["DEFAULT_GW"]
        self.dns_server = config["DNS_SERVER"]
        self.server_ip = config["SERVER_IP"]
        self.secure_socket_buffer = []
        self.routing_ = routing.Routing()
        self.dns_ = dns.DNS()
        self.sm = state.StateMachine()

        try:
            self.t["start"] = perf_counter()
            self.sock = socket.create_connection((config["SERVER_IP"], config["SERVER_PORT"]),
                                                 timeout=float(os.environ.get("PQ_CONNECT_TIMEOUT", "5")))
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            dead_peer_detection(self.sock)
            self.t["tcp"] = perf_counter()
            # Full TLS 1.3 handshake: server certificate verified here, our
            # certificate and CertificateVerify sent here.
            self.secure_socket = self.ctx.wrap_socket(
                self.sock, server_hostname=config["SERVER_HOSTNAME"], server_side=False)
            self.t["tls"] = perf_counter()
            # A stuck set-up must end with a logged error, not be killed silently.
            self.secure_socket.settimeout(float(os.environ.get("PQ_SETUP_TIMEOUT", "20")))
            self.group = pq_tls.enforce_group(self.secure_socket)   # fail closed on a policy mismatch
            if self.hybrid_mode != "off":
                s = self.secure_socket
                attest = bool(os.environ.get("PQ_ATTEST", config.get("ATTEST", "")))
                self.hybrid, _, _, _ = self.hybrid_tls.client_hybrid(
                    s, self.hep, self.hybrid_mode, self.hybrid_policy, config["SERVER_HOSTNAME"],
                    s.sendall, lambda: s.recv(65536), None, attest)
                self.t["pq"] = perf_counter()
        except Exception as e:
            self.write_timing(False, "%s: %s" % (type(e).__name__, str(e)[:160]))
            raise
        self.sm.connected()

    def write_timing(self, ok, error=""):
        t = self.t
        ms = lambda a, b: "%.3f" % ((t[b] - t[a]) * 1000) if a in t and b in t else ""
        last = [k for k in ("config", "auth", "pq", "tls", "tcp") if k in t]
        before_auth = "pq" if "pq" in t else "tls"
        row = {"time": "%.3f" % time(), "label": self.label, "ok": int(ok),
               "tcp_ms": ms("start", "tcp"), "tls_ms": ms("tcp", "tls"), "pq_ms": ms("tls", "pq"),
               "auth_ms": ms(before_auth, "auth"), "config_ms": ms("auth", "config"),
               "total_ms": ms("start", last[0]) if last else "",
               "tls": "", "cipher": "", "group": self.group, "hybrid": self.hybrid,
               "groups": self.policy["groups"],
               "sigalgs": self.policy["sigalgs"], "error": error}
        hep = getattr(self, "hep", None)
        if hep is not None and hep.tpm_doc is not None:
            import tpm_keystore
            if tpm_keystore._tpm is not None:
                row["tpm_init_ms"] = "%.3f" % tpm_keystore._tpm.init_ms
            row.update({k: "%.3f" % v for k, v in hep.last.items() if k in TPM_FIELDS})
        if ok or "tls" in t:
            try:
                row["tls"] = self.secure_socket.version()
                row["cipher"] = self.secure_socket.cipher()[0]
            except Exception:
                pass
        new_file = not os.path.exists(self.timing_log)
        with open(self.timing_log, "a", newline="") as f:
            w = csv.DictWriter(f, fieldnames=TIMING_FIELDS)
            if new_file:
                w.writeheader()
            w.writerow(row)
        print("timing:", row)

    def recv_packet(self):
        """One complete tunnel packet. The original client assumed one recv() = one packet;
        when ACK and configuration arrived in the same TCP read, the configuration was lost
        and the client hung. Leftover bytes stay in the buffer shared with the data path."""
        hl = packet.Packet.get_header_length()
        while True:
            b = self.secure_socket_buffer
            if len(b) >= hl:
                n = packet.Packet.get_total_length(b)
                if len(b) >= n:
                    pkt = bytearray(b[:n])
                    self.secure_socket_buffer = b[n:]
                    return pkt
            data = self.secure_socket.recv(self.buffer_size)
            if not data:
                raise ConnectionError("server closed the connection")
            self.secure_socket_buffer += bytearray(data)

    def write_to_tun(self, payload):
        if not payload:
            return
        self.tun.write(bytes(bytearray(payload)))

    def write_to_secure_socket(self, payload):
        if not payload:
            return
        userdata = packet.DataPacket()
        userdata.set_payload(payload)
        self.secure_socket.send(userdata.get_buffer())

    def read_from_secure_socket(self):
        buf = bytearray(self.secure_socket.recv(self.buffer_size))
        if len(buf) == 0:
            raise Exception("Socket was closed")
        self.secure_socket_buffer += buf
        if len(self.secure_socket_buffer) <= packet.Packet.get_header_length():
            return None
        packet_length = packet.Packet.get_total_length(self.secure_socket_buffer)
        if packet_length > len(self.secure_socket_buffer):
            return None
        buf = self.secure_socket_buffer[0:packet_length]
        self.secure_socket_buffer = self.secure_socket_buffer[packet_length:]
        userdata = packet.DataPacket(buf)
        if userdata.get_type() != packet.PACKET_TYPE_DATA:
            return None
        return userdata.get_payload()

    def read_from_tun(self):
        return bytearray(self.tun.read(self.tun_mtu))

    def tun_loop(self):
        print("Starting to read from TLS socket...")
        while True:
            try:
                self.write_to_tun(self.read_from_secure_socket())
            except Exception as e:
                print("Connection was closed: TLS->TUN %s: %s" % (type(e).__name__, e), flush=True)
                self.lost = True          # main loop exits; a supervisor restarts the client
                break

    def tls_loop(self):
        print("Starting to read from tun device....")
        while True:
            try:
                self.write_to_secure_socket(self.read_from_tun())
            except Exception as e:
                print("Connection was closed: TUN->TLS %s: %s" % (type(e).__name__, e), flush=True)
                self.lost = True
                break

    def loop(self):
        config = self.config
        while True:
            if self.sm.is_unknown():
                sleep(0.01)
                continue
            elif self.sm.is_connected():
                print("Sending authentication data...")
                p = packet.AuthenticationPacket()
                p.set_username(bytearray(config["USERNAME"], encoding="ASCII"))
                p.set_password(bytearray(config["PASSWORD"], encoding="ASCII"))
                self.secure_socket.send(p.get_buffer())
                self.sm.waiting_for_authentication()
            elif self.sm.is_waiting_for_authentication():
                try:
                    buf = self.recv_packet()
                except (ssl.SSLError, OSError) as e:
                    # In TLS 1.3 a server that rejects our certificate tells us here.
                    self.write_timing(False, "waiting for authentication: %s: %s" % (type(e).__name__, str(e)[:150]))
                    return
                p = packet.Packet(buf)
                if p.get_type() == packet.PACKET_TYPE_ACK:
                    print("Authentication succeeded...")
                    self.t["auth"] = perf_counter()
                    self.sm.authenticated()
                elif p.get_type() == packet.PACKET_TYPE_NACK:
                    print("Authentication failed...")
                    self.write_timing(False, "credentials rejected (NACK)")
                    return
            elif self.sm.is_authenticated():
                try:
                    buf = self.recv_packet()
                except (ssl.SSLError, OSError) as e:
                    self.write_timing(False, "waiting for configuration: %s: %s" % (type(e).__name__, str(e)[:150]))
                    return
                if len(buf) > 0:
                    p = packet.ConfigurationPacket(buf)
                    if p.get_type() != packet.PACKET_TYPE_CONFIGURATION:
                        continue
                    print("Got configuration packet...")
                    if (utils.Utils.check_buffer_is_empty(p.get_ipv4_address()) or
                            utils.Utils.check_buffer_is_empty(p.get_netmask()) or
                            utils.Utils.check_buffer_is_empty(p.get_mtu())):
                        print("Invalid configuration")
                        self.write_timing(False, "invalid configuration packet")
                        break
                    self.tun = tun.Tun(config["TUN_NAME"],
                                       bytearray(p.get_ipv4_address()).decode(encoding="ASCII"),
                                       bytearray(p.get_netmask()).decode(encoding="ASCII"),
                                       struct.unpack("I", bytearray(p.get_mtu()))[0])
                    self.tun_mtu = struct.unpack("I", bytearray(p.get_mtu()))[0]
                    self.tun_ip = bytearray(p.get_ipv4_address()).decode(encoding="ASCII")
                    iface_guard(self.tun_ip, config["TUN_NAME"])
                    if not self.local_test:
                        self.routing_.configure_default_route(bytearray(p.get_ipv4_address()).decode(encoding="ASCII"))
                        self.routing_.configure_tunnel_route(self.server_ip, self.default_gw)
                        self.dns_.configure_dns(self.dns_server)
                    self.t["config"] = perf_counter()
                    self.write_timing(True)
                    if os.environ.get("PQ_EXIT_AFTER_SETUP"):
                        # benchmark mode: the tunnel is up; record it and leave
                        # (the exit hook restores the default route)
                        self.secure_socket.close()
                        return
                    self.sm.configured()
            elif self.sm.is_configured():
                self.secure_socket.settimeout(None)       # tunnel running: block normally
                self.tun_thread = threading.Thread(target=self.tun_loop)
                self.tls_thread = threading.Thread(target=self.tls_loop)
                self.tun_thread.daemon = True
                self.tls_thread.daemon = True
                self.tun_thread.start()
                self.tls_thread.start()
                self.sm.running()
            elif self.sm.is_running():
                # The original client stayed here forever after the tunnel dropped ("please restart
                # the client"). Now it exits with status 3, so a supervisor (systemd Restart=always,
                # or tunnel_supervisor.sh) brings the tunnel straight back.
                if getattr(self, "lost", False):
                    print("tunnel lost - exiting (status 3) so that the supervisor reconnects", flush=True)
                    try:
                        self.secure_socket.close()
                    except Exception:
                        pass
                    sys.exit(3)
                sleep(0.05)

    def exit_handler(self):
        if getattr(self, "tun_ip", None):
            iface_guard(self.tun_ip, self.config["TUN_NAME"], on=False)
        if not self.local_test:
            self.routing_.restore_default_route(self.default_gw)


client = Client(config)
atexit.register(client.exit_handler)
import signal
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))   # so that exit_handler runs on terminate
client.loop()
