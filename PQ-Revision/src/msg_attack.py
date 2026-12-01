#!/usr/bin/env python3
"""
Message substitution / injection / impersonation tests for the PQ tunnel (reviewer comments 7 and 12).

Run on the CP machine, with the NRF agent running on the NRF machine (same testbed file as fiveg_bench.py):

  sudo PY fiveg_bench.py agent --testbed TB --role nrf              # on the NRF machine
  sudo PY msg_attack.py --testbed TB --alg falcon512 --tag ma1      # on the CP machine

Tests (each row of <tag>_attacks.csv has expected vs observed):
  M1a  on-path attacker changes one byte of a client->server TLS record     expect: record rejected, session closed
  M1b  same, server->client                                                 expect: record rejected, session closed
  M2   on-path attacker replays (duplicates) a client->server TLS record    expect: record rejected, session closed
  M3a  client with a certificate from another CA (rogue PKI)                expect: handshake refused by the server
  M3b  tunnel server with a certificate from another CA (rogue endpoint)    expect: handshake refused by the client
  M4   outsider on the LAN routes to the tunnel addresses (10.0.0.1 via the  M4a guard off: accepted (finding)
       NRF LAN address, 10.0.0.2 via the CP LAN address) and sends SBI/TCP   M4b guard on (default): refused
       guard = iptables -I INPUT -d <tun addr> ! -i <tun> -j DROP (+ lo ACCEPT), set by server_pq/client_pq
  M5   compromised CP host (inside the tunnel) registers a fake NF          expect: accepted (hop-by-hop
                                                                             trust; the tunnel authenticates
                                                                             hosts, not NF messages)
The on-path attacker is a TCP relay on the CP machine between the tunnel client and server; the client is
pointed at the relay, so every TLS record passes through it.
"""
import argparse, csv, json, os, re, select, signal, socket, subprocess, sys, threading, time, uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fiveg_bench as fb

RELAY_PORT, ROGUE_PORT = 8443, 9443


# ------------------------------------------------------------------ on-path relay
class Relay:
    """TCP relay that forwards TLS records one by one and, when armed, alters or replays the next
    application_data record in one direction."""
    def __init__(self, listen, target):
        self.target, self.mode, self.armed, self.done = target, "pass", False, []
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(listen)
        self.srv.listen(4)
        threading.Thread(target=self.accept, daemon=True).start()

    def arm(self, mode):
        self.mode, self.armed, self.done = mode, True, []

    def accept(self):
        while True:
            c, _ = self.srv.accept()
            try:
                u = socket.create_connection(self.target, timeout=5)
            except OSError:
                c.close()
                continue
            threading.Thread(target=self.pump, args=(c, u), daemon=True).start()

    def pump(self, c, u):
        bufs = {c: b"", u: b""}
        peer = {c: u, u: c}
        name = {c: "c2s", u: "s2c"}
        try:
            while True:
                r, _, _ = select.select([c, u], [], [], 1)
                for s in r:
                    d = s.recv(65536)
                    if not d:
                        raise EOFError
                    bufs[s] += d
                    while len(bufs[s]) >= 5:                          # whole TLS records only
                        n = 5 + int.from_bytes(bufs[s][3:5], "big")
                        if len(bufs[s]) < n:
                            break
                        rec, bufs[s] = bufs[s][:n], bufs[s][n:]
                        out = [rec]
                        if self.armed and rec[0] == 23 and self.mode.endswith(name[s]):
                            self.armed = False
                            if self.mode.startswith("tamper"):
                                i = 5 + (n - 5) // 2                    # one ciphertext byte in the middle
                                out = [rec[:i] + bytes([rec[i] ^ 0x01]) + rec[i + 1:]]
                                self.done.append("flipped byte %d of a %d-byte %s record" % (i, n, name[s]))
                            elif self.mode.startswith("replay"):
                                out = [rec, rec]
                                self.done.append("sent a %d-byte %s record twice" % (n, name[s]))
                        for o in out:
                            peer[s].sendall(o)
        except (EOFError, OSError):
            pass
        finally:
            c.close()
            u.close()


# ------------------------------------------------------------------ helpers
def sbi(addr, method="GET", path="/nnrf-nfm/v1/nf-instances", body=None, ns=None, timeout=3):
    """HTTP/2 request to an Open5GS SBI server; returns (status code, body)."""
    cmd = ([] if not ns else ["ip", "netns", "exec", ns]) + [
        "curl", "-s", "--http2-prior-knowledge", "-m", str(timeout), "-X", method, "-H", "User-Agent: AUSF",
        "-H", "Accept: application/json", "-w", "\n%{http_code}", "http://%s:7777%s" % (addr, path)]
    if body is not None:
        cmd[-1:-1] = ["-H", "Content-Type: application/json", "-d", json.dumps(body)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    out = r.stdout.rsplit("\n", 1)
    return (out[-1] if out[-1].strip() else "000"), out[0] if len(out) > 1 else ""


def fake_profile(nid, ip):
    return {"nfInstanceId": nid, "nfType": "AUSF", "nfStatus": "REGISTERED", "ipv4Addresses": [ip],
            "heartBeatTimer": 3600}


def tail_since(path, pos):
    try:
        with open(path) as f:
            f.seek(pos)
            return f.read()
    except OSError:
        return ""


def size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def first(pattern, text):
    m = re.search(pattern, text)
    return m.group(0).strip() if m else ""


class Client:
    """A tunnel client process with its own config (server address can point at the relay or a rogue server)."""
    def __init__(self, node, cfg, server, port, certdir=None, tag="x", env=None):
        self.timing = os.path.join(node.work, "attack_%s_timing.csv" % tag)
        if os.path.exists(self.timing):
            os.remove(self.timing)
        env_extra = env
        cmd, env, self.log = node.client_cmd("A", cfg, self.timing)
        conf = env["PQ_CONFIG"]
        c = {}
        exec(open(conf).read(), c)
        c = c["config"]
        c.update(SERVER_IP=server, SERVER_PORT=port, DEFAULT_GW=server, DNS_SERVER=server)
        if certdir:
            c.update(CA_CERTIFICATE=certdir + "/ca.pem", CLIENT_CERT=certdir + "/client.pem",
                     CLIENT_KEY=certdir + "/client.key", PQ_KEY=certdir + "/client.pqkey")
        conf = conf.replace(".py", "_%s.py" % tag)
        open(conf, "w").write("config = %r\n" % c)
        env["PQ_CONFIG"] = conf
        env.update(env_extra or {})
        self.log = self.log.replace(".out", "_%s.out" % tag)
        self.p = subprocess.Popen(cmd, cwd=node.src, env=env, stdout=open(self.log, "w"), stderr=subprocess.STDOUT)

    def rows(self):
        return fb.read_rows(self.timing)

    def up(self, t=30):
        end = time.time() + t
        while time.time() < end:
            if any(r.get("ok") == "1" for r in self.rows()) and os.path.exists("/sys/class/net/pqa"):
                return True
            if self.p.poll() is not None:
                return False
            time.sleep(0.1)
        return False

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(5)
            except subprocess.TimeoutExpired:
                self.p.kill()
        t = time.time()
        while os.path.exists("/sys/class/net/pqa") and time.time() - t < 5:
            time.sleep(0.1)


# ------------------------------------------------------------------ tests
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--testbed", required=True)
    ap.add_argument("--certs", default="certs/oqs")
    ap.add_argument("--alg", default="falcon512")
    ap.add_argument("--kex", default="hybrid_kex", choices=list(fb.GROUPS))
    ap.add_argument("--rogue-certs", default="/tmp/rogue_pki", help="certificate set from another CA (made if missing)")
    ap.add_argument("--outsider-ns", help="network namespace of an outsider host on the LAN (netns lab); "
                                          "on real machines leave empty and run the printed commands on a third host")
    ap.add_argument("--tests", nargs="+", default=["M1a", "M1b", "M2", "M3a", "M3b", "M4", "M5"])
    ap.add_argument("--tag", required=True)
    a = ap.parse_args()

    tb = json.load(open(a.testbed))
    node = fb.Node(tb, "cp")
    nrf = fb.Remote(tb, "nrf")
    cfg = {"alg": a.alg, "kex": a.kex, "mode": "none", "certs": a.certs, "label": "%s__%s" % (a.alg, a.kex)}
    cp_ip, nrf_ip = node.ipof("cp"), node.ipof("nrf")
    def nrf_log(name, pos=None):
        """Size of (pos=None) or text after pos in a tunnel-server evidence file on the NRF machine."""
        r = nrf.call(cmd="logtail", name=name, pos=pos)
        return r["size"] if pos is None else r["text"]
    rows = []

    def record(tid, attack, expected, observed, ok, evidence):
        rows.append({"time": "%.3f" % time.time(), "label": cfg["label"], "test": tid, "attack": attack,
                     "expected": expected, "observed": observed, "result": "as expected" if ok else "FINDING",
                     "evidence": evidence.replace("\n", " | ")[:400]})
        print("%-4s %-11s %s\n     evidence: %s" % (tid, rows[-1]["result"], observed, rows[-1]["evidence"]), flush=True)

    relay = Relay((cp_ip, RELAY_PORT), (nrf_ip, node.port))
    try:
        nrf.call(cmd="up", scenario="nrf", cfg=cfg)

        # ---- M1a / M1b / M2: on-path record tampering and replay
        for tid, mode, what in (("M1a", "tamper_c2s", "flip one byte of a client->server TLS record"),
                                ("M1b", "tamper_s2c", "flip one byte of a server->client TLS record"),
                                ("M2", "replay_c2s", "replay a client->server TLS record")):
            if tid not in a.tests:
                continue
            cl = Client(node, cfg, cp_ip, RELAY_PORT, tag=tid)
            if not cl.up():
                record(tid, what, "rejected", "tunnel did not come up through the relay", False, tail_since(cl.log, 0))
                cl.stop()
                continue
            base = sbi("10.0.0.1")[0]
            pos = nrf_log("tunnel_A_server.out")
            relay.arm(mode)
            code = sbi("10.0.0.1")[0]
            time.sleep(3)
            cl_exit = cl.p.poll()
            srv_txt, cl_txt = nrf_log("tunnel_A_server.out", pos), tail_since(cl.log, 0)
            reason = first(r"Connection was closed: .*", srv_txt if mode.endswith("c2s") else cl_txt)
            rejected = bool(relay.done) and code != "200" and cl_exit is not None
            obs = ("%s; SBI request through the tunnel before the attack: HTTP %s, during: HTTP %s; tunnel client "
                   "exit status %s" % ("; ".join(relay.done) or "relay saw no record", base, code, cl_exit))
            record(tid, what, "record rejected (AEAD check), session closed, no altered data delivered",
                   obs, rejected, reason or first(r"Connection was closed.*", srv_txt + cl_txt))
            cl.stop()
            time.sleep(1)

        # ---- M3a / M3b: certificates from another CA
        if {"M3a", "M3b"} & set(a.tests):
            rd = os.path.join(a.rogue_certs, a.alg)
            if not os.path.exists(os.path.join(rd, "server.pem")):
                env = dict(os.environ, OPENSSL_CONF=node.policy(a.kex),
                           OPENSSL=os.environ.get("OPENSSL", os.path.join(os.path.dirname(node.py), "openssl")))
                subprocess.run([node.py, "gen_certs.py", "--out", a.rogue_certs, "--server-name", "strangebit.com",
                                "--algs", a.alg], cwd=node.src, env=env, check=True, stdout=subprocess.DEVNULL)
        if "M3a" in a.tests:
            pos = nrf_log("tunnel_A_events.csv")
            cl = Client(node, cfg, nrf_ip, node.port, certdir=os.path.join(a.rogue_certs, a.alg), tag="M3a")
            up = cl.up(15)
            time.sleep(1)
            evt = nrf_log("tunnel_A_events.csv", pos)
            cl.stop()
            rej = [l for l in evt.splitlines() if ",rejected," in l]
            record("M3a", "client presents a certificate issued by another CA", "handshake refused by the server",
                   "tunnel %s; server events: %d rejected" % ("UP" if up else "not established", len(rej)),
                   (not up) and bool(rej), (rej[-1] if rej else evt) + " || client: " +
                   first(r".*(error|Error|failed|alert).*", tail_since(cl.log, 0)))
        if "M3b" in a.tests:
            rd = os.path.join(a.rogue_certs, a.alg)
            conf = os.path.join(node.work, "rogue_server_config.py")
            open(conf, "w").write("config = %r\n" % {
                "TUN_ADDRESS": "10.0.9.1", "TUN_NETMASK": "255.255.255.0", "LISTEN_ADDRESS": cp_ip,
                "LISTEN_PORT": ROGUE_PORT, "TUN_NAME": "pqr", "TUN_MTU": 1500, "BUFFER_SIZE": 1500,
                "CERTIFICATE_CHAIN": rd + "/server.pem", "PRIVATE_KEY": rd + "/server.key",
                "CA_CERTIFICATE": rd + "/ca.pem", "PQ_KEY": rd + "/server.pqkey",
                "EVENT_LOG": os.path.join(node.work, "rogue_events.csv"), "SALT": "WH!{*ewP]x}0RHoP9k|nu_L(R9jm*/:i"})
            rlog = os.path.join(node.work, "rogue_server.out")
            rs = subprocess.Popen([node.py, "-u", "server/server_pq.py"], cwd=node.src, env=node.tenv(cfg, conf),
                                  stdout=open(rlog, "w"), stderr=subprocess.STDOUT)
            fb.wait_for(lambda: os.path.exists("/sys/class/net/pqr") or rs.poll() is not None, 20, "rogue server")
            cl = Client(node, cfg, cp_ip, ROGUE_PORT, tag="M3b")
            up = cl.up(15)
            time.sleep(1)
            cl.stop()
            rs.terminate()
            rs.wait(5)
            bad = [r for r in cl.rows() if r.get("ok") == "0"]
            record("M3b", "tunnel server (impersonated endpoint) presents a certificate issued by another CA",
                   "handshake refused by the client", "tunnel %s; client set-up rows with ok=0: %d" % (
                       "UP" if up else "not established", len(bad)), (not up) and bool(bad),
                   (bad[-1].get("error", "") if bad else "") + " || " +
                   first(r".*(certificate|verify|error).*", tail_since(cl.log, 0)))

        # ---- M4: outsider on the LAN, straight to the tunnel addresses (NRF side 10.0.0.1, CP side 10.0.0.2)
        if "M4" in a.tests:
            if not a.outsider_ns:                           # real machines: a third device on the LAN
                try:
                    for guard in (False, True):
                        nid = str(uuid.uuid4())
                        rules = nrf.call(cmd="guard", on=guard)["rules"]
                        cl = Client(node, cfg, nrf_ip, node.port, tag="M4" + ("b" if guard else "a"),
                                    env={"PQ_IFACE_GUARD": "1" if guard else "0"})
                        cl.up()
                        body = json.dumps(fake_profile(nid, "192.168.50.99"))
                        print("\n=== M4%s (interface guard %s). On a THIRD device on the same LAN (not this one, not "
                              "the NRF machine) run:\n\n  sudo ip route replace 10.0.0.1/32 via %s\n"
                              "  curl -s --http2-prior-knowledge -m 3 -X PUT -H 'User-Agent: AUSF' "
                              "-H 'Content-Type: application/json' -d '%s' -w '\\nHTTP %%{http_code}\\n' "
                              "http://10.0.0.1:7777/nnrf-nfm/v1/nf-instances/%s\n"
                              % ("b" if guard else "a", "ON" if guard else "OFF", nrf_ip, body, nid), flush=True)
                        input("Then press Enter here (type what curl printed into the chat later)... ")
                        listed = nid in sbi("10.0.0.1")[1]
                        inside = sbi("10.0.0.1")[0]
                        local_nrf = nrf.call(cmd="probe")["count"]
                        if listed:
                            sbi("10.0.0.1", "DELETE", "/nnrf-nfm/v1/nf-instances/" + nid)
                        record("M4" + ("b" if guard else "a"),
                               "outsider on the LAN registers a fake NF at the NRF tunnel address via the NRF LAN "
                               "address; interface guard " + ("ON (default)" if guard else "OFF (PQ_IFACE_GUARD=0)"),
                               "refused; tunnel traffic and the NRF host's own local traffic still work",
                               "fake NF from the outsider listed by the NRF: %s | through the tunnel: HTTP %s; NRF host "
                               "local query: %s NF instances" % (listed, inside, local_nrf),
                               not listed and inside == "200" and local_nrf is not None,
                               "NRF iptables: %s" % ("; ".join(rules) or "none"))
                        cl.stop()
                finally:
                    nrf.call(cmd="guard", on=True)
            else:
                ns = a.outsider_ns
                for net, via in (("10.0.0.1/32", nrf_ip), ("10.0.0.2/32", cp_ip)):
                    subprocess.run(["ip", "netns", "exec", ns, "ip", "route", "replace", net, "via", via], check=True)
                try:
                    for guard in (False, True):
                        nid = str(uuid.uuid4())
                        rules = nrf.call(cmd="guard", on=guard)["rules"]
                        cl = Client(node, cfg, nrf_ip, node.port, tag="M4" + ("b" if guard else "a"),
                                    env={"PQ_IFACE_GUARD": "1" if guard else "0"})
                        cl.up()
                        lst = socket.socket()                       # a service bound to the CP tunnel address
                        lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                        lst.bind(("10.0.0.2", 7799))
                        lst.listen(4)
                        g, gbody = sbi("10.0.0.1", ns=ns)
                        p, _ = sbi("10.0.0.1", "PUT", "/nnrf-nfm/v1/nf-instances/" + nid,
                                   fake_profile(nid, "192.168.50.99"), ns=ns)
                        listed = nid in sbi("10.0.0.1")[1]          # checked from the CP, through the tunnel
                        inside = sbi("10.0.0.1")[0]
                        local_nrf = nrf.call(cmd="probe")["count"]  # NRF host -> its own tunnel address (lo)
                        cp_out = subprocess.run(["ip", "netns", "exec", ns, "timeout", "3", "bash", "-c",
                                                 "echo > /dev/tcp/10.0.0.2/7799"],
                                                stderr=subprocess.DEVNULL).returncode == 0
                        try:
                            socket.create_connection(("10.0.0.2", 7799), timeout=2).close()
                            cp_local = True
                        except OSError:
                            cp_local = False
                        lst.close()
                        if listed:
                            sbi("10.0.0.1", "DELETE", "/nnrf-nfm/v1/nf-instances/" + nid)
                        accepted = g == "200" or p in ("200", "201") or cp_out
                        record("M4" + ("b" if guard else "a"),
                               "outsider on the LAN (not in the tunnel) routes to the tunnel addresses via the "
                               "hosts' LAN addresses; interface guard " + ("ON (default)" if guard else
                                                                            "OFF (PQ_IFACE_GUARD=0)"),
                               "refused; tunnel traffic and each host's own local traffic still work",
                               "to NRF 10.0.0.1: GET HTTP %s, fake NF PUT HTTP %s, fake NF listed: %s; to CP 10.0.0.2:"
                               " TCP connect %s | through the tunnel: HTTP %s; NRF host local query: %s NF "
                               "instances; CP host local connect: %s" % (
                                   g, p, listed, "accepted" if cp_out else "refused", inside, local_nrf,
                                   "ok" if cp_local else "FAILED"),
                               not accepted and inside == "200" and local_nrf is not None and cp_local,
                               "NRF iptables: %s; NRF reply to outsider: %s" % (
                                   "; ".join(rules) or "none", gbody[:100]))
                        cl.stop()
                finally:
                    nrf.call(cmd="guard", on=True)                   # back to the default
                    for net in ("10.0.0.1/32", "10.0.0.2/32"):
                        subprocess.run(["ip", "netns", "exec", ns, "ip", "route", "del", net],
                                       stderr=subprocess.DEVNULL)

        # ---- M5: compromised CP host, inside the tunnel
        if "M5" in a.tests:
            nid = str(uuid.uuid4())
            cl = Client(node, cfg, nrf_ip, node.port, tag="M5")
            cl.up()
            p, body = sbi("10.0.0.1", "PUT", "/nnrf-nfm/v1/nf-instances/" + nid, fake_profile(nid, "10.0.0.66"))
            listed = nid in sbi("10.0.0.1")[1]
            d, _ = sbi("10.0.0.1", "DELETE", "/nnrf-nfm/v1/nf-instances/" + nid)
            cl.stop()
            record("M5", "compromised CP host registers a fake AUSF through its own authenticated tunnel",
                   "accepted: the tunnel authenticates the host (hop-by-hop), not each NF message",
                   "fake NF PUT HTTP %s, listed by the NRF: %s (removed again: DELETE HTTP %s)" % (p, listed, d),
                   p in ("200", "201") and listed, body[:160])
    finally:
        try:
            nrf.call(cmd="down")
        except Exception:
            pass
        node.down()
        out = a.tag + "_attacks.csv"
        with open(out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["time", "label", "test", "attack", "expected", "observed", "result",
                                              "evidence"])
            w.writeheader()
            w.writerows(rows)
        print("wrote " + out)


if __name__ == "__main__":
    main()
