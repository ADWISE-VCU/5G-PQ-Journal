import socket
import ssl
import sys
import os
import struct
import threading
import select
from time import sleep, time
import atexit
import csv

# Add current directory to Python path
sys.path.append(os.getcwd())

# Importing necessary modules from common package
from common import packet
from common import database
from common import state
from common import pool
from common import tun
from common import utils
from common import dns
from common import routing
from common import nat

# Importing configuration and database
# PQ_SERVER_CONFIG or PQ_CONFIG=/path/to/config.py selects another config file. The original config.py is never edited.
_cfg = os.environ.get("PQ_SERVER_CONFIG") or os.environ.get("PQ_CONFIG")
if _cfg:
    import runpy
    config = runpy.run_path(_cfg)["config"]
else:
    from config import config

# Mutual-TLS contexts and endpoint policy (pq_tls.py sits in the src/ directory)
import pq_tls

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


class Server:
    """
    Initializes the server
    """
    def __init__(self, config, database):
        """
        Initialize the database
        """
        self.database = database

        """
        Initialize state machine
        """
        self.sm = state.StateMachine()

        """
        Initialize IP address pool
        """
        self.ip_pool = pool.IpPool(config["TUN_ADDRESS"], config["TUN_NETMASK"])

        """
        Server configuration
        """
        self.hostname = config["LISTEN_ADDRESS"]
        self.port = config["LISTEN_PORT"]
        self.tun_address = config["TUN_ADDRESS"]
        self.tun_name = config["TUN_NAME"]
        self.tun_netmask = config["TUN_NETMASK"]
        self.tun_mtu = config["TUN_MTU"]
        self.buffer_size = config["BUFFER_SIZE"]
        self.salt = config["SALT"]

        """
        Create secure socket and bind it to address and port
        """
        # TLS 1.3 only, server certificate + REQUIRED client certificate.
        # Key-exchange groups and signature algorithms come from the policy
        # file this process was started with (OPENSSL_CONF=...).
        self.ctx = pq_tls.server_context(
            config["CERTIFICATE_CHAIN"], config["PRIVATE_KEY"],
            config.get("CA_CERTIFICATE"), config.get("REQUIRE_CLIENT_CERT", True))
        self.event_log = config.get("EVENT_LOG", "server_events.csv")
        # Hybrid certificates (hybrid_cert.py) + PQ proof of possession (hybrid_tls.py).
        #   HYBRID_MODE   "off" (default) | "both"
        #   HYBRID_POLICY "strict" (refuse legacy peers) | "permissive" (accept them as classical-only)
        #   PQ_KEY        this server's PQ private key file (server.pqkey)
        self.hybrid_mode = os.environ.get("PQ_HYBRID_MODE", config.get("HYBRID_MODE", "off"))
        self.hybrid_policy = os.environ.get("PQ_HYBRID_POLICY", config.get("HYBRID_POLICY", "strict"))
        if self.hybrid_mode != "off":
            import hybrid_tls
            self.hybrid_tls = hybrid_tls
            self.ctx.set_alpn_protocols([hybrid_tls.ALPN])
            self.hep = hybrid_tls.Endpoint(None, "server", cert=config["CERTIFICATE_CHAIN"],
                                           key=config["PRIVATE_KEY"], pqkey=config["PQ_KEY"],
                                           ca=config["CA_CERTIFICATE"])
            # TPM attestation of client keys: ATTEST "off" | "required", AK_REGISTRY from tpm_keystore.py enroll
            self.attest = os.environ.get("PQ_ATTEST_POLICY", config.get("ATTEST", "off"))
            self.registry = hybrid_tls.load_registry(os.environ.get("PQ_AK_REGISTRY", config.get("AK_REGISTRY")))
        self.policy = pq_tls.active_policy()
        print("TLS policy:", self.policy)

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Small control packets (ACK, configuration) must not wait for Nagle/delayed-ACK
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock.bind((self.hostname, self.port))
        self.sock.listen(5)
        self.secure_sock = self.ctx.wrap_socket(self.sock, server_side=True)

        """
        Create tun interface
        """
        self.tun = tun.Tun(self.tun_name, self.tun_address, self.tun_netmask, self.tun_mtu)
        self.tun_fd = self.tun.tun.fileno()
        iface_guard(self.tun_address, self.tun_name)
        self.session = None          # the one live connection (see new_session)

        """
        Configure NATing
        """
        # PQ_LOCAL_TEST=1: client and server on one PC, so leave forwarding/iptables alone
        self.local_test = bool(os.environ.get("PQ_LOCAL_TEST"))
        self.nat_ = nat.NAT()
        if not self.local_test:
            self.nat_.enable_forwarding()
            self.nat_.masquerade_tun_interface()

        """
        Initialize secure socket buffer
        """
        self.secure_socket_buffer = []

    """
    Writes data to TUN interface
    """
    def write_to_tun(self, payload):
        if not payload:
            return
        self.tun.write(bytes(bytearray(payload)))

    """
    Per-connection session.
    The original server kept one shared client_socket and one shared receive buffer,
    and its TUN->TLS thread never ended when a client left: it stayed blocked on the
    TUN device, and the next packet the kernel put on the TUN (IPv6 router
    solicitation, mDNS, any routed packet) was framed as a DataPacket and written
    to whatever socket was current - i.e. into the NEXT client's handshake.
    Each set-up therefore had a chance of receiving a stray DataPacket where it
    expected the PQ proof / ACK / configuration, proportional to how long that
    set-up takes (largest for SLH-DSA). Now every connection owns its socket,
    buffer, stop flag and threads, and the old threads are joined before the next
    accept.
    """
    def new_session(self, sock):
        return {"sock": sock, "stop": threading.Event(), "buf": b"", "threads": [], "ip": None}

    def end_session(self, sess):
        if sess is None:
            return
        sess["stop"].set()
        try:
            sess["sock"].close()
        except Exception:
            pass
        for t in sess["threads"]:
            if t is not threading.current_thread():
                t.join(2)
        if sess["ip"] is not None:
            self.ip_pool.release_ip(sess["ip"])
            sess["ip"] = None

    def _session_closed(self, sess, reason=""):
        """Called by a session thread when its connection ends."""
        if not sess["stop"].is_set():
            sess["stop"].set()
            print("Connection was closed" + (": " + reason if reason else ""), flush=True)
            try:
                self.log_event("closed", "", "", "", reason)
            except Exception:
                pass
            try:
                sess["sock"].close()
            except Exception:
                pass
            if self.session is sess:
                self.sm.unknown()

    """
    Writes data packet into the session's secure socket (raises on failure)
    """
    def write_to_secure_socket(self, sess, payload):
        if not payload:
            return
        userdata = packet.DataPacket()
        userdata.set_payload(payload)
        sess["sock"].sendall(userdata.get_buffer())

    """
    Reads one data packet from the session's secure socket
    """
    def read_from_secure_socket(self, sess):
        buf = sess["sock"].recv(self.buffer_size)
        if len(buf) == 0:
            raise Exception("Socket was closed")
        sess["buf"] += bytes(buf)
        if len(sess["buf"]) <= packet.Packet.get_header_length():
            return None
        packet_length = packet.Packet.get_total_length(bytearray(sess["buf"]))
        if packet_length > len(sess["buf"]):
            return None
        buf = bytearray(sess["buf"][:packet_length])
        sess["buf"] = sess["buf"][packet_length:]
        userdata = packet.DataPacket(buf)
        if userdata.get_type() != packet.PACKET_TYPE_DATA:
            return None
        return userdata.get_payload()

    """
    Reads data from TUN interface (None after 0.2 s without a packet)
    """
    def read_from_tun(self, timeout=0.2):
        r, _, _ = select.select([self.tun_fd], [], [], timeout)
        if not r:
            return None
        return self.tun.read(self.tun_mtu)

    def drain_tun(self):
        """Drop packets that queued on the TUN while no client was running."""
        n = 0
        while self.read_from_tun(0) is not None:
            n += 1
        return n

    """
    TLS -> TUN loop of one session
    """
    def tun_loop(self, sess):
        reason = ""
        while not sess["stop"].is_set():
            try:
                self.write_to_tun(self.read_from_secure_socket(sess))
            except Exception as e:
                reason = "TLS->TUN %s: %s" % (type(e).__name__, e)
                break
        self._session_closed(sess, reason)

    """
    TUN -> TLS loop of one session
    """
    def tls_loop(self, sess):
        reason = ""
        while not sess["stop"].is_set():
            try:
                pkt = self.read_from_tun()
                if pkt is not None and not sess["stop"].is_set():
                    self.write_to_secure_socket(sess, pkt)
            except Exception as e:
                reason = "TUN->TLS %s: %s" % (type(e).__name__, e)
                break
        self._session_closed(sess, reason)

    """
    Main loop
    """
    def loop(self):
        while True:
            if self.sm.is_unknown():
                sock = None
                self.end_session(self.session)       # old threads are gone before the next client
                self.session = None
                try:
                    (sock, addr) = self.secure_sock.accept()
                    dead_peer_detection(sock)
                    self.client_socket = sock
                    self.session = self.new_session(sock)
                    self.client_address = addr
                    group = pq_tls.enforce_group(sock)       # fail closed on a policy mismatch
                    auth = "classical"
                    if self.hybrid_mode != "off":
                        sock.settimeout(15)
                        auth, _ = self.hybrid_tls.server_hybrid(sock, self.hep, self.hybrid_mode, self.hybrid_policy,
                                                                sock.sendall, lambda: sock.recv(65536), None,
                                                                self.attest, self.registry)
                        sock.settimeout(None)
                    self.log_event("accepted", addr[0], sock.version(), sock.cipher()[0], "", group, auth)
                    self.sm.connected()
                except Exception as e:
                    reason = "%s: %s" % (type(e).__name__, str(e)[:160])
                    print("Handshake rejected:", reason)
                    self.log_event("rejected", "", "", "", reason, "")
                    if sock is not None:
                        try:
                            sock.close()
                        except Exception:
                            pass
                    sleep(0.2)
                    continue
            elif self.sm.is_connected():
                buf = None
                try:
                    buf = bytearray(self.client_socket.recv(self.buffer_size))
                    if len(buf) == 0:
                        raise Exception("Socket was closed")
                except:
                    print("Failed to read from socket...")
                    self.client_socket.close()
                    self.sm.unknown()
                    continue
                if len(buf) > 0:
                    print("Received authentication packet...")
                    print("TLS connection is UP...")
                    p = packet.AuthenticationPacket(buf)
                    try:
                        if p.get_type() != packet.PACKET_TYPE_AUTHENTICATION:
                            continue
                        if utils.Utils.check_buffer_is_empty(p.get_password()):
                            print("Invalid credentials")
                            try:
                                nack = packet.NegativeAcknowledgementPacket()
                                self.client_socket.send(nack.get_buffer())
                                self.client_socket.close()
                            except:
                                print("Failed to write into socket...")
                            self.sm.unknown()
                            continue
                        if utils.Utils.check_buffer_is_empty(p.get_username()):
                            print("Invalid credentials")
                            try:
                                nack = packet.NegativeAcknowledgementPacket()
                                self.client_socket.send(nack.get_buffer())
                                self.client_socket.close()
                            except:
                                print("Failed to write into socket...")
                            self.sm.unknown()
                            continue
                        if self.database.is_authentic(p.get_username(), p.get_password(), self.salt):
                            self.sm.authenticated()
                            try:
                                ack = packet.AcknowledgementPacket()
                                self.client_socket.send(ack.get_buffer())
                            except:
                                print("Failed to write data into socket...")
                                self.sm.unknown()
                        else:
                            try:
                                nack = packet.NegativeAcknowledgementPacket()
                                self.client_socket.send(nack.get_buffer())
                                self.client_socket.close()
                            except:
                                print("Failed to write into socket...")
                            self.sm.unknown()
                    except:
                        self.client_socket.close()
                        self.sm.unknown()
                        print("Could not parse data")
            elif self.sm.is_authenticated():
                self.client_ip = self.ip_pool.lease_ip()
                self.session["ip"] = self.client_ip
                configuration = packet.ConfigurationPacket()
                configuration.set_netmask(list(bytearray(self.tun_netmask, encoding="ASCII")))
                configuration.set_default_gw(list(bytearray(self.tun_address, encoding="ASCII")))
                configuration.set_ipv4_address(list(bytearray(self.client_ip, encoding="ASCII")))
                configuration.set_mtu(list(struct.pack("I", self.tun_mtu)))
                try:
                    self.client_socket.send(configuration.get_buffer())
                    self.sm.configured()
                except:
                    self.sm.unknown()
                    print("Failed to write into socket...")
            elif self.sm.is_configured():
                sess = self.session
                self.drain_tun()
                self.tun_thread = threading.Thread(target=self.tun_loop, args=(sess,))
                self.tls_thread = threading.Thread(target=self.tls_loop, args=(sess,))
                self.tun_thread.daemon = True
                self.tls_thread.daemon = True
                sess["threads"] = [self.tun_thread, self.tls_thread]
                # Enter RUNNING before the threads start: a client that leaves at once
                # makes tun_loop reset the state, and that reset must not be overwritten.
                self.sm.running()
                self.tun_thread.start()
                self.tls_thread.start()
            elif self.sm.is_running():
                # was sleep(10): a new client then waited up to 10 s for accept()
                sleep(0.05)

    def log_event(self, event, peer, tls, cipher, reason, group="", auth=""):
        """One CSV row per TLS handshake outcome (evidence for the negative tests)."""
        new_file = not os.path.exists(self.event_log)
        with open(self.event_log, "a", newline="") as f:
            w = csv.writer(f)
            if new_file:
                w.writerow(["time", "event", "peer", "tls", "cipher", "group", "auth", "groups", "sigalgs", "reason"])
            w.writerow(["%.3f" % time(), event, peer, tls, cipher, group, auth,
                        self.policy["groups"], self.policy["sigalgs"], reason])

    def exit_handler(self):
        iface_guard(self.tun_address, self.tun_name, on=False)
        if self.local_test:
            return
        self.nat_.disable_forwarding()
        self.nat_.disable_masquerade_tun_interface()

# Start the server
database_instance = database.FileDatabase("./server/database.dat")
server = Server(config, database_instance)
atexit.register(server.exit_handler)
import signal
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))   # so that exit_handler runs on terminate
server.loop()
