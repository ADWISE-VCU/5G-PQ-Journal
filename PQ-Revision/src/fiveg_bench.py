#!/usr/bin/env python3
"""
fiveg_bench.py - Open5GS + UERANSIM registration through the PQ TLS tunnels, measured.

Same layout as the original testbed (README of 5G_PQ):
  tunnel A  NRF (server, 10.0.0.1)  <- CP  (client, 10.0.0.2)   SCP binds 10.0.0.2, NRF 10.0.0.1
  tunnel B  CP  (server, 10.0.1.1)  <- gNB (client, 10.0.1.2)   AMF NGAP 10.0.1.1, gNB NGAP 10.0.1.2
  tunnel C  gNB (server, 10.0.2.1)  <- UE  (client, 10.0.2.2)   gNB radio link 10.0.2.1
"notls" runs the same functions on the LAN addresses with no tunnel (baseline).
The tunnels run routing-neutral (PQ_LOCAL_TEST=1): no default-route, DNS or NAT changes,
only the tunnel subnets go through the tunnels, which is all the 5G signalling needs.

Every machine:   sudo <python> fiveg_bench.py agent --testbed testbed.json --role nrf|cp|gnb
NRF registration (run on the CP machine; agent needed on the NRF machine):
   sudo <python> fiveg_bench.py nrf-reg --testbed testbed.json --nfs scp|cp --certs certs/oqs \
        --algs notls rsa2048 mldsa44 --kexes classical_kex hybrid_kex --runs 100 --tag lab_nrfscp
UE registration (run on the UE machine; agents on the NRF, CP and gNB machines):
   sudo <python> fiveg_bench.py ue-reg --testbed testbed.json --certs certs/oqs --algs ... --runs 100 --tag lab_ue

Measures per run (all from the measuring machine's own clock):
  tunnel_ms      tunnel set-up (TCP connect -> tunnel configured), from the tunnel client
  reg_ms         NRF: first SBI SYN to the NRF -> last 'NF registered' log line of the NFs
                 UE : 'Sending Initial Registration' -> 'Initial Registration is successful' (UE log)
  total_ms       tunnel_ms + reg_ms
  *_bytes/_pkts  frames on the wire (outer, encrypted) in the set-up phase and in the registration
                 window; inner_* = the 5G packets inside the tunnel (TUN interface)
  UE runs also report the AMF's view (InitialUEMessage -> Registration complete) and the
  packets on the gNB-AMF and CP-NRF links in that window, measured at the CP machine.
"""
import argparse, csv, json, math, os, re, signal, socket, statistics, subprocess, sys, time
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
TPL = os.path.join(HERE, "fiveg_templates")
CTRL_PORT = 47100                      # nrf agent; cp agent +1, gnb agent +2 (they may share a machine)
ROLE_PORT = {"nrf": 0, "cp": 1, "gnb": 2}
TUNNELS = {"A": ("nrf", "cp", "10.0.0", "pqa"), "B": ("cp", "gnb", "10.0.1", "pqb"),
           "C": ("gnb", "ue", "10.0.2", "pqc")}
GROUPS = {"classical_kex": "X25519", "hybrid_kex": "X25519MLKEM768"}
CP_NFS = ["scp", "amf", "smf", "ausf", "udm", "udr", "pcf", "nssf", "bsf"]
SUB = {"supi": "imsi-001010000000001", "key": "465B5CE8B199B49FAA5F0A2EE238A6BC",
       "opc": "E8ED289DEBA952E4283B54E88E6183CA"}


def home_path(p):
    """'~/x' -> home of the user who ran sudo (not /root), so one testbed file fits every machine."""
    p = os.path.expanduser(p) if not p.startswith("~") or not os.environ.get("SUDO_USER") else p
    if p.startswith("~"):
        import pwd
        p = pwd.getpwnam(os.environ["SUDO_USER"]).pw_dir + p[1:]
    return p


def now():
    return time.time()


def log_time(line):
    """Open5GS '11/19 16:52:16.303: ...' or UERANSIM '[2026-11-19 16:52:16.303] ...' -> epoch."""
    m = re.match(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\]", line)
    if m:
        return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S.%f").timestamp()
    m = re.match(r"(\d\d/\d\d \d\d:\d\d:\d\d\.\d{3}):", line)
    if m:
        y = datetime.now().year
        return datetime.strptime("%d/%s" % (y, m.group(1)), "%Y/%m/%d %H:%M:%S.%f").timestamp()
    return None


def lines_with(path, pattern):
    if not os.path.exists(path):
        return []
    rx = re.compile(pattern)
    out = []
    with open(path, errors="replace") as f:
        for ln in f:
            ln = re.sub(r"\x1b\[[0-9;]*m", "", ln)        # UERANSIM colours
            if rx.search(ln):
                t = log_time(ln)
                if t:
                    out.append((t, ln.strip()))
    return out


def wait_for(cond, timeout, what):
    t0 = now()
    while now() - t0 < timeout:
        r = cond()
        if r:
            return r
        time.sleep(0.01)
    raise RuntimeError("timeout (%ds) waiting for %s" % (timeout, what))


def tail(path, n=5):
    try:
        return " | ".join(open(path, errors="replace").read().strip().splitlines()[-n:])
    except OSError:
        return ""


class Node:
    def __init__(self, tb, role):
        self.tb, self.role = tb, role
        n = dict(tb)
        n.update(tb["nodes"][role])
        self.n = n
        self.ip, self.iface = n["ip"], n["iface"]
        self.py, self.src = home_path(n["python"]), home_path(n["tunnel_src"])
        self.o5g = home_path(n.get("open5gs", ""))
        self.uer = home_path(n.get("ueransim", ""))
        self.port = int(n.get("tunnel_port", 443))
        self.work = os.path.join(n.get("work", "/tmp/fiveg"), role)
        os.makedirs(self.work, exist_ok=True)
        self.procs = []                 # (name, Popen) in start order
        # which tunnels exist; machines that share an address talk directly (loopback), no tunnel
        self.tunnels = set(tb.get("tunnels", ["A", "B", "C"]))
        self.cap = []

    def ipof(self, role):
        return self.tb["nodes"][role]["ip"]

    def uses(self, tid, cfg):
        return cfg["alg"] != "notls" and tid in self.tunnels

    def cap_iface(self, *peers):
        """A peer on this same machine talks over loopback: capture on every interface then."""
        return "any" if any(self.ipof(p) == self.ip for p in peers) else self.iface

    # ---------------------------------------------------------------- tunnels
    def policy(self, kex):
        f = os.path.join(self.work, kex + ".cnf")
        if not os.path.exists(f):
            subprocess.run([self.py, "pq_tls.py", "policy", "--out", f, "--groups", GROUPS[kex], "--providers"]
                           + list(self.n.get("providers", ["default", "oqsprovider"])),
                           cwd=self.src, check=True, stdout=subprocess.DEVNULL)
        return f

    def tenv(self, cfg, conf):
        e = dict(os.environ, OPENSSL_CONF=self.policy(cfg["kex"]), PQ_CONFIG=conf, PQ_LOCAL_TEST="1",
                 PQ_HYBRID_MODE="both" if cfg["mode"] == "both" else "off", PQ_HYBRID_POLICY="strict")
        e.pop("PQ_EXIT_AFTER_SETUP", None)
        return e

    def certs(self, cfg):
        d = os.path.join(self.src, cfg["certs"], cfg["alg"])
        if not os.path.exists(os.path.join(d, "server.pem")):
            raise RuntimeError("no certificate set %s on %s" % (d, self.role))
        return d

    def start_server(self, tid, cfg):
        srv, cli, net, tun = TUNNELS[tid]
        d = self.certs(cfg)
        conf = os.path.join(self.work, "tunnel_%s_server_config.py" % tid)
        open(conf, "w").write("config = %r\n" % {
            "TUN_ADDRESS": net + ".1", "TUN_NETMASK": "255.255.255.0", "LISTEN_ADDRESS": self.ip,
            "LISTEN_PORT": self.port, "TUN_NAME": tun, "TUN_MTU": 1500, "BUFFER_SIZE": 1500,
            "CERTIFICATE_CHAIN": d + "/server.pem", "PRIVATE_KEY": d + "/server.key",
            "CA_CERTIFICATE": d + "/ca.pem", "PQ_KEY": d + "/server.pqkey",
            "EVENT_LOG": os.path.join(self.work, "tunnel_%s_events.csv" % tid),
            "SALT": "WH!{*ewP]x}0RHoP9k|nu_L(R9jm*/:i"})
        log = os.path.join(self.work, "tunnel_%s_server.out" % tid)
        p = subprocess.Popen([self.py, "-u", "server/server_pq.py"], cwd=self.src, env=self.tenv(cfg, conf),
                             stdout=open(log, "w"), stderr=subprocess.STDOUT)
        self.procs.append(("tunnel_%s_server" % tid, p))
        try:
            wait_for(lambda: os.path.exists("/sys/class/net/" + tun) or p.poll() is not None, 20, "tunnel server " + tid)
        except RuntimeError:
            pass
        if p.poll() is not None or not os.path.exists("/sys/class/net/" + tun):
            raise RuntimeError("tunnel %s server did not start: %s" % (tid, tail(log)))

    def client_cmd(self, tid, cfg, timing):
        """Command, environment and log file of a tunnel client (also used by the restart supervisor)."""
        srv, cli, net, tun = TUNNELS[tid]
        d = self.certs(cfg)
        conf = os.path.join(self.work, "tunnel_%s_client_config.py" % tid)
        sip = self.ipof(srv)
        open(conf, "w").write("config = %r\n" % {
            "SERVER_IP": sip, "SERVER_PORT": self.port, "USERNAME": self.n.get("username", "dmitriy"),
            "PASSWORD": self.n.get("password", "test"), "TUN_NAME": tun, "SERVER_HOSTNAME": "strangebit.com",
            "CA_CERTIFICATE": d + "/ca.pem", "CLIENT_CERT": d + "/client.pem", "CLIENT_KEY": d + "/client.key",
            "PQ_KEY": d + "/client.pqkey", "TIMING_LOG": timing, "BUFFER_SIZE": 1500,
            "DEFAULT_GW": sip, "DNS_SERVER": sip})
        log = os.path.join(self.work, "tunnel_%s_client.out" % tid)
        env = self.tenv(cfg, conf)
        env["PQ_LABEL"] = cfg["label"]
        return [self.py, "-u", "client/client_pq.py"], env, log

    def start_client(self, tid, cfg, timing):
        srv, cli, net, tun = TUNNELS[tid]
        before = len(read_rows(timing))
        cmd, env, log = self.client_cmd(tid, cfg, timing)
        p = subprocess.Popen(cmd, cwd=self.src, env=env, stdout=open(log, "a"), stderr=subprocess.STDOUT)
        self.procs.append(("tunnel_%s_client" % tid, p))

        def done():
            r = read_rows(timing)
            return r[-1] if len(r) > before else (p.poll() is not None and {"ok": "0", "error": "client exited: " + tail(log, 2)})
        row = wait_for(done, 30, "tunnel %s client" % tid)
        if row.get("ok") != "1":
            raise RuntimeError("tunnel %s failed: %s" % (tid, row.get("error")))
        wait_for(lambda: os.path.exists("/sys/class/net/" + tun), 5, "client TUN " + tun)
        return row, now()

    # ---------------------------------------------------------------- 5G functions
    def addrs(self, cfg):
        a = self.uses("A", cfg)
        b = self.uses("B", cfg)
        c = self.uses("C", cfg)
        return dict(NRF="10.0.0.1" if a else self.ipof("nrf"), SCP="10.0.0.2" if a else self.ipof("cp"),
                    AMF_NGAP="10.0.1.1" if b else self.ipof("cp"), GNB_NGAP="10.0.1.2" if b else self.ipof("gnb"),
                    LINK="10.0.2.1" if c else self.ipof("gnb"))

    def fill(self, tpl, out, **kv):
        s = open(os.path.join(TPL, tpl)).read()
        for k, v in kv.items():
            s = s.replace("@%s@" % k, str(v))
        left = [l for l in s.splitlines() if re.search(r"@[A-Z_]+@", l.split("#", 1)[0])]
        if left:
            raise RuntimeError("unfilled placeholder in %s: %s" % (tpl, left[0].strip()))
        open(out, "w").write(s)

    def start_o5g(self, nfs, cfg):
        a = self.addrs(cfg)
        plmn = self.n.get("plmn", ["001", "01"])
        out = {}
        for nf in nfs:
            y = os.path.join(self.work, nf + ".yaml")
            lg = os.path.join(self.work, nf + ".log")
            if os.path.exists(lg):
                os.remove(lg)
            self.fill(nf + ".yaml", y, PREFIX=self.o5g, LOG=lg, NRF=a["NRF"], SCP=a["SCP"], AMF_NGAP=a["AMF_NGAP"],
                      MCC=plmn[0], MNC=plmn[1], DB_URI=self.n.get("db_uri", "mongodb://localhost/open5gs"),
                      UPF_GTPU=self.ip)
            p = subprocess.Popen([os.path.join(self.o5g, "bin", "open5gs-%sd" % nf), "-c", y],
                                 cwd=self.work, stdout=subprocess.DEVNULL, stderr=open(lg + ".err", "w"))
            self.procs.append((nf, p))
            out[nf] = lg
        return out

    def wait_registered(self, logs, timeout=30):
        def ok():
            got = {}
            for nf, lg in logs.items():
                h = lines_with(lg, r"NF registered \[Heartbeat")
                if not h:
                    return None
                got[nf] = h[0][0]
            return got
        try:
            return wait_for(ok, timeout, "NF registration")
        except RuntimeError:
            missing = [nf for nf, lg in logs.items() if not lines_with(lg, r"NF registered \[Heartbeat")]
            raise RuntimeError("not registered: %s (%s)" % (missing, "; ".join(
                "%s: %s" % (nf, tail(logs[nf], 2) or tail(logs[nf] + ".err", 2)) for nf in missing[:3])))

    def start_nrf(self, cfg):
        lg = self.start_o5g(["nrf"], cfg)["nrf"]
        wait_for(lambda: lines_with(lg, r"NRF initialize\.\.\.done"), 20, "NRF start (%s)" % tail(lg + ".err", 2))

    def start_gnb(self, cfg):
        a = self.addrs(cfg)
        plmn = self.n.get("plmn", ["001", "01"])
        y = os.path.join(self.work, "gnb.yaml")
        lg = os.path.join(self.work, "gnb.log")
        self.fill("gnb.yaml", y, MCC=plmn[0], MNC=plmn[1], LINK_IP=a["LINK"], NGAP_IP=a["GNB_NGAP"],
                  GTP_IP=self.ip, AMF=a["AMF_NGAP"])
        p = subprocess.Popen([os.path.join(self.uer, "build", "nr-gnb"), "-c", y], cwd=self.work,
                             stdout=open(lg, "w"), stderr=subprocess.STDOUT)
        self.procs.append(("gnb", p))
        wait_for(lambda: lines_with(lg, r"NG Setup procedure is successful"), 30, "gNB NG Setup (%s)" % tail(lg, 3))

    def ue_config(self, cfg):
        plmn = self.n.get("plmn", ["001", "01"])
        s = dict(SUB, **self.n.get("subscriber", {}))
        y = os.path.join(self.work, "ue.yaml")
        self.fill("ue.yaml", y, SUPI=s["supi"], MCC=plmn[0], MNC=plmn[1], KEY=s["key"], OPC=s["opc"],
                  GNB=self.addrs(cfg)["LINK"])
        return y

    # ---------------------------------------------------------------- capture
    def capture_start(self, name, iface=None, bpf=""):
        f = os.path.join(self.work, name + ".pcap")
        if os.path.exists(f):
            os.remove(f)
        cmd = ["tshark", "-q", "-i", iface or self.iface, "-w", f, "-F", "pcap"] + (["-f", bpf] if bpf else [])
        p = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=open(f + ".err", "w"))
        wait_for(lambda: os.path.exists(f) and os.path.getsize(f) >= 24 or p.poll() is not None, 10, "tshark " + name)
        if p.poll() is not None:
            raise RuntimeError("tshark failed: " + tail(f + ".err", 2))
        time.sleep(0.3)
        self.cap.append((p, f))
        return f

    def capture_stop(self):
        for p, f in self.cap:
            time.sleep(0.05)
            p.send_signal(signal.SIGINT)
        for p, f in self.cap:
            try:
                p.wait(10)
            except subprocess.TimeoutExpired:
                p.kill()
        self.cap = []

    # ---------------------------------------------------------------- teardown
    def stop(self, names=None):
        keep = []
        for name, p in reversed(self.procs):
            if names is None or name in names:
                if p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(5)
                    except subprocess.TimeoutExpired:
                        p.kill()
                        p.wait()
            else:
                keep.insert(0, (name, p))
        self.procs = keep

    def down(self):
        self.capture_stop()
        order = ["ue", "gnb"] + CP_NFS + ["nrf"]
        self.stop([n for n in order])
        time.sleep(0.5)                          # NFs deregister through the tunnel first
        self.stop()


def read_rows(path):
    """Rows of a CSV another process may be appending to: complete lines only."""
    if not os.path.exists(path):
        return []
    with open(path) as f:
        text = f.read()
    if not text.endswith("\n"):
        text = text[:text.rfind("\n") + 1]
    return list(csv.DictReader(text.splitlines()))


def packets(pcap, flt=""):
    """[(time, length)] of the frames matching a display filter."""
    if not os.path.exists(pcap):
        return []
    cmd = ["tshark", "-r", pcap, "-T", "fields", "-e", "frame.time_epoch", "-e", "frame.len"]
    if flt:
        cmd += ["-Y", flt]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    return [(float(a), int(b)) for a, b in (l.split("\t") for l in out.splitlines() if "\t" in l)]


def nf_register_done(pcap):
    """(request time, reply time) of each NFRegister (PUT .../nf-instances/<id>) answered 201/200, by reply."""
    out = subprocess.run(["tshark", "-r", pcap, "-d", "tcp.port==7777,http2", "-Y", "http2.type==1", "-T", "fields",
                          "-e", "frame.time_epoch", "-e", "tcp.stream", "-e", "http2.type", "-e", "http2.streamid",
                          "-e", "http2.headers.method", "-e", "http2.headers.path", "-e", "http2.headers.status"],
                         capture_output=True, text=True).stdout
    pending, done = {}, []
    for ln in out.splitlines():
        f = (ln.split("\t") + [""] * 7)[:7]
        t, stream = float(f[0]), f[1]
        types, sids = f[2].split(","), f[3].split(",")
        hs = [sid for ty, sid in zip(types, sids) if ty == "1"]
        if f[4]:
            for sid, m, path in zip(hs, f[4].split(","), f[5].split(",")):
                if m == "PUT" and "/nnrf-nfm/v1/nf-instances/" in path:
                    pending[(stream, sid)] = t
        if f[6]:
            for sid, st in zip(hs, f[6].split(",")):
                if (stream, sid) in pending and st in ("200", "201"):
                    done.append((pending.pop((stream, sid)), t))
    return sorted(done, key=lambda x: x[1])


def window(pk, t0, t1):
    sel = [l for t, l in pk if t0 <= t <= t1]
    return len(sel), sum(sel)


def cfg_list(a):
    out = []
    for alg in a.algs:
        if alg == "notls":
            out.append({"alg": "notls", "kex": "", "mode": "none", "certs": a.certs, "label": "notls"})
            continue
        for kex in a.kexes:
            for mode in a.modes:
                lab = "%s__%s" % (alg, kex) + ("" if mode == "none" else "__" + mode)
                out.append({"alg": alg, "kex": kex, "mode": mode, "certs": a.certs, "label": lab})
    return out


# ==================================================================== pre-flight checks
def preflight(node, scenario, cfgs):
    """Problems that would make runs fail on this machine, as plain sentences."""
    bad, r = [], node.role
    from shutil import which
    if not which("tshark"):
        bad.append("tshark missing: sudo apt-get install -y tshark")
    # every other machine must be reached through the interface under test (Wi-Fi), not another one
    for other, o in node.tb["nodes"].items():
        if o["ip"] == node.ip:
            continue
        rt = subprocess.run(["ip", "route", "get", o["ip"]], capture_output=True, text=True).stdout
        m = re.search(r"\bdev (\S+)", rt)
        if m and m.group(1) != node.iface:
            bad.append("traffic to %s (%s) would leave through %s, not %s - put both machines on the same Wi-Fi "
                       "network or fix 'iface'" % (other, o["ip"], m.group(1), node.iface))
    if not os.path.exists("/sys/class/net/" + node.iface):
        bad.append("interface %s does not exist (set 'iface' for %s in the testbed file)" % (node.iface, r))
    try:
        t = socket.socket()
        t.bind((node.ip, 0))
        t.close()
    except OSError:
        bad.append("this machine does not have the address %s (set 'ip' for %s)" % (node.ip, r))
    for f in ("server/server_pq.py", "client/client_pq.py", "pq_tls.py"):
        if not os.path.exists(os.path.join(node.src, f)):
            bad.append("tunnel folder %s has no %s" % (node.src, f))
    if not os.path.exists(node.py):
        bad.append("python %s not found" % node.py)
    need = {"nrf": ["nrf"], "cp": CP_NFS if scenario == "ue" else ["scp"] + ([] if scenario == "nrf-scp" else CP_NFS[1:])}
    for nf in need.get(r, []):
        b = os.path.join(node.o5g, "bin", "open5gs-%sd" % nf)
        if not os.path.exists(b):
            bad.append("Open5GS binary %s not found (set 'open5gs' to the install folder)" % b)
    if r in ("gnb", "ue"):
        b = os.path.join(node.uer, "build", "nr-" + ("gnb" if r == "gnb" else "ue"))
        if not os.path.exists(b):
            bad.append("UERANSIM binary %s not found (set 'ueransim')" % b)
        if not os.path.exists("/proc/sys/net/ipv6"):
            bad.append("IPv6 is disabled in the kernel; UERANSIM needs it (remove ipv6.disable=1)")
    if r == "gnb" or (r == "cp" and scenario != "nrf-scp"):
        try:
            socket.socket(socket.AF_INET, socket.SOCK_STREAM, 132).close()
        except OSError:
            bad.append("no SCTP in this kernel (AMF, SMF and gNB need it): sudo apt-get install -y lksctp-tools; sudo modprobe sctp")
    if r == "cp" and scenario != "nrf-scp":
        m = re.match(r"mongodb://([^/:]+)(?::(\d+))?", node.n.get("db_uri", "mongodb://localhost/open5gs"))
        try:
            socket.create_connection((m.group(1), int(m.group(2) or 27017)), 3).close()
        except (OSError, AttributeError):
            bad.append("MongoDB not reachable at %s (sudo systemctl start mongod)" % node.n.get("db_uri"))
    serves = {"nrf": "A" in node.tunnels, "cp": scenario == "ue" and "B" in node.tunnels,
              "gnb": "C" in node.tunnels}
    if serves.get(r) and any(c["alg"] != "notls" for c in cfgs):
        try:
            t = socket.socket()
            t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            t.bind((node.ip, node.port))
            t.close()
        except OSError:
            bad.append("port %d on %s is in use - is the old tunnel server (server.py) still running?" % (node.port, node.ip))
    old = subprocess.run(["pgrep", "-a", "-f", "open5gs-|nr-gnb|nr-ue|server/server|client/client"],
                         capture_output=True, text=True).stdout.strip()
    mine = {str(p.pid) for _, p in node.procs} | {str(os.getpid())}
    old = [l for l in old.splitlines() if l.split()[0] not in mine and "fiveg_bench" not in l and "pgrep" not in l]
    if old:
        bad.append("old processes still running (stop them first): " + "; ".join(l.split(None, 1)[1][:60] for l in old[:4]))
    for c in cfgs:
        if c["alg"] != "notls" and r in TUNNEL_ROLES and not os.path.exists(os.path.join(node.src, c["certs"], c["alg"], "server.pem")):
            bad.append("no certificate set %s/%s on %s" % (c["certs"], c["alg"], r))
            break
    return bad


TUNNEL_ROLES = {"nrf", "cp", "gnb", "ue"}


# ==================================================================== agent
def role_up(node, scenario, cfg):
    info = {}
    timing = os.path.join(node.work, "core_tunnels.csv")
    if node.role == "nrf":
        if node.uses("A", cfg):
            node.start_server("A", cfg)
        node.start_nrf(cfg)
    elif node.role == "cp":
        if node.uses("A", cfg):
            info["A"], _ = node.start_client("A", cfg, timing)
        if node.uses("B", cfg):
            node.start_server("B", cfg)
        node.wait_registered(node.start_o5g(CP_NFS, cfg))
        node.capture_start("cp_" + cfg["label"], iface=node.cap_iface("gnb"),
                           bpf="host %s or host %s" % (node.ipof("gnb"), node.ipof("nrf")))
    elif node.role == "gnb":
        if node.uses("B", cfg):
            info["B"], _ = node.start_client("B", cfg, timing)
        if node.uses("C", cfg):
            node.start_server("C", cfg)
        node.start_gnb(cfg)
    return info


def cp_windows(node, cfg):
    """AMF's view of each UE registration + packets on gNB-AMF and CP-NRF links in that window."""
    lg = os.path.join(node.work, "amf.log")
    starts = lines_with(lg, r"InitialUEMessage")
    ends = lines_with(lg, r"\] Registration complete")
    pc = os.path.join(node.work, "cp_%s.pcap" % cfg["label"])
    g, r = node.ipof("gnb"), node.ipof("nrf")
    f_gnb = ("ip.addr==%s && tcp.port==%d" % (g, node.port)) if node.uses("B", cfg) else ("ip.addr==%s && sctp" % g)
    f_nrf = ("ip.addr==%s && tcp.port==%d" % (r, node.port)) if node.uses("A", cfg) else ("ip.addr==%s && tcp.port==7777" % r)
    pg, pn = packets(pc, f_gnb), packets(pc, f_nrf)
    out, ei = [], 0
    for ts, _ in starts:
        while ei < len(ends) and ends[ei][0] < ts:
            ei += 1
        if ei >= len(ends):
            out.append({"amf_reg_ms": ""})
            continue
        te = ends[ei][0]
        ei += 1
        a, b = window(pg, ts - 0.002, te + 0.01)
        c, d = window(pn, ts - 0.002, te + 0.01)
        out.append({"amf_reg_ms": "%.3f" % ((te - ts) * 1000), "gnb_amf_pkts": a, "gnb_amf_bytes": b,
                    "cp_nrf_pkts": c, "cp_nrf_bytes": d})
    return out


def agent(a):
    tb = json.load(open(a.testbed))
    node = Node(tb, a.role)
    allow = {n["ip"] for r, n in tb["nodes"].items() if r != a.role}
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    port = CTRL_PORT + ROLE_PORT[a.role]
    srv.bind((node.ip, port))
    srv.listen(2)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print("agent %s on %s:%d, accepting %s" % (a.role, node.ip, port, sorted(allow)), flush=True)
    cfg = None
    import threading
    lock = threading.Lock()
    wd = {"on": False, "crashes": []}

    def watchdog():
        """Like systemd Restart=always, RestartSec=2 for open5gs-nrfd: if the NRF exits on its own, start it again."""
        while True:
            time.sleep(0.2)
            with lock:
                if not wd["on"]:
                    continue
                p = dict(node.procs).get("nrf")
                if p is None or p.poll() is None:
                    continue
                t = now()
                print("watchdog: NRF exited with status %s - restarting in 2 s" % p.returncode, flush=True)
                node.procs = [(n, q) for n, q in node.procs if n != "nrf"]
            time.sleep(2)
            with lock:
                if wd["on"]:
                    node.start_nrf(cfg)
                    wd["crashes"].append({"time": t, "status": p.returncode, "restarted": now()})
    threading.Thread(target=watchdog, daemon=True).start()
    try:
        while True:
            c, (peer, _) = srv.accept()
            if peer not in allow:
                c.close()
                continue
            f = c.makefile("rw")
            for line in f:
                req = json.loads(line)
                rep = {"ok": True}
                lock.acquire()
                try:
                    if req["cmd"] == "ping":
                        rep["role"] = a.role
                    elif req["cmd"] == "check":
                        rep["problems"] = preflight(node, req["scenario"], req["cfgs"])
                    elif req["cmd"] == "up":
                        node.down()
                        cfg = req["cfg"]
                        print("up %s %s" % (req["scenario"], cfg["label"]), flush=True)
                        rep["tunnels"] = role_up(node, req["scenario"], cfg)
                        wd["on"], wd["crashes"] = bool(req.get("watchdog")), []
                    elif req["cmd"] == "crashes":
                        rep["crashes"] = wd["crashes"]
                    elif req["cmd"] == "restart_nrf":          # NRF process only; tunnel stays
                        node.stop(["nrf"])
                        node.start_nrf(cfg)
                    elif req["cmd"] == "restart_server":       # tunnel server (its TUN address goes) + NRF
                        node.stop(["nrf"])
                        node.stop(["tunnel_A_server"])
                        node.start_server("A", cfg)
                        node.start_nrf(cfg)
                    elif req["cmd"] == "guard":                # restart the tunnel server with its guard on/off
                        os.environ["PQ_IFACE_GUARD"] = "1" if req.get("on") else "0"
                        node.stop(["nrf"])
                        node.stop(["tunnel_A_server"])
                        node.start_server("A", cfg)
                        node.start_nrf(cfg)
                        r = subprocess.run(["iptables", "-w", "-S", "INPUT"], capture_output=True, text=True)
                        rep["rules"] = [l for l in r.stdout.splitlines() if TUNNELS["A"][2] + ".1" in l]
                    elif req["cmd"] == "logtail":              # tunnel server evidence for msg_attack.py
                        name = req["name"]
                        if name not in ("tunnel_A_server.out", "tunnel_A_events.csv"):
                            raise ValueError("not an evidence file: " + name)
                        path = os.path.join(node.work, name)
                        rep["size"] = os.path.getsize(path) if os.path.exists(path) else 0
                        rep["text"] = ""
                        if req.get("pos") is not None and os.path.exists(path):
                            with open(path) as fh:
                                fh.seek(req["pos"])
                                rep["text"] = fh.read()[-20000:]
                    elif req["cmd"] == "probe":                # SBI query on the NRF host itself (loopback path)
                        rep["count"] = nrf_count(TUNNELS["A"][2] + ".1", 2)
                    elif req["cmd"] == "windows":
                        node.capture_stop()
                        rep["windows"] = cp_windows(node, cfg)
                    elif req["cmd"] == "down":
                        wd["on"] = False
                        node.down()
                except Exception as e:                       # report, keep serving
                    rep = {"ok": False, "error": "%s: %s" % (type(e).__name__, e)}
                    print("error:", rep["error"], flush=True)
                finally:
                    lock.release()
                f.write(json.dumps(rep) + "\n")
                f.flush()
            c.close()
    finally:
        node.down()


class Remote:
    def __init__(self, tb, role):
        self.role, self.ip = role, tb["nodes"][role]["ip"]
        try:
            self.s = socket.create_connection((self.ip, CTRL_PORT + ROLE_PORT[role]), timeout=300)
        except OSError as e:
            sys.exit("cannot reach the %s agent at %s:%d (%s) - is it running, is the IP right, is the port open?"
                     % (role, self.ip, CTRL_PORT + ROLE_PORT[role], e))
        self.f = self.s.makefile("rw")

    def call(self, **req):
        self.f.write(json.dumps(req) + "\n")
        self.f.flush()
        rep = json.loads(self.f.readline())
        if not rep.get("ok"):
            raise RuntimeError("%s agent: %s" % (self.role, rep.get("error")))
        return rep


# ==================================================================== runners
RUN_FIELDS = ["time", "label", "run", "ok", "error", "tunnel_ms", "tunnel_tls_ms", "tunnel_pq_ms", "reg_ms",
              "scp_reg_ms", "cp_reg_ms", "total_ms", "nf_start_to_reg_ms", "ue_start_to_reg_ms", "last_nf", "rrc_to_reg_ms", "setup_pkts", "setup_bytes", "reg_pkts",
              "reg_bytes", "total_pkts", "total_bytes", "inner_reg_pkts", "inner_reg_bytes", "amf_reg_ms",
              "gnb_amf_pkts", "gnb_amf_bytes", "cp_nrf_pkts", "cp_nrf_bytes"]


def write_row(path, row):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=RUN_FIELDS, extrasaction="ignore")
        if new:
            w.writeheader()
        w.writerow(row)


def nrf_run(node, cfg, nfs, k):
    """One NF-registration run on the CP machine. Returns a result row."""
    tls = cfg["alg"] != "notls"
    row = {"time": "%.3f" % now(), "label": cfg["label"], "run": k}
    nrf = node.ipof("nrf")
    lan = node.capture_start("lan", bpf="host " + nrf)
    t_up = None
    if tls:
        tr, t_up = node.start_client("A", cfg, os.path.join(node.work, "tunnel_runs.csv"))
        row.update(tunnel_ms=tr["total_ms"], tunnel_tls_ms=tr["tls_ms"], tunnel_pq_ms=tr["pq_ms"])
        inner = node.capture_start("tun", iface="pqa", bpf="tcp port 7777")
    t_nf = now()
    if "scp" in nfs and len(nfs) > 1:
        # SCP first, then the other functions together (starting all at once makes Open5GS 2.4.9's SCP
        # lose an occasional forwarded reply, and that NF then waits out its 10 s request timeout)
        logs = node.start_o5g(["scp"], cfg)
        reg = node.wait_registered(logs)
        rest = [n for n in nfs if n != "scp"]
        logs.update(node.start_o5g(rest, cfg))
        reg = node.wait_registered(logs)
    else:
        logs = node.start_o5g(nfs, cfg)
        reg = node.wait_registered(logs)
    t_end = max(reg.values())
    row["last_nf"] = max(reg, key=reg.get)
    time.sleep(0.2)
    node.stop(nfs)
    time.sleep(0.4)                               # de-registration crosses the tunnel
    node.stop(["tunnel_A_client"])
    node.capture_stop()
    sbi = inner if tls else lan
    syn = packets(sbi, "tcp.flags.syn==1 && tcp.flags.ack==0 && tcp.dstport==7777")
    if not syn:
        raise RuntimeError("no SBI connection to the NRF captured")
    t0 = syn[0][0]
    rep = nf_register_done(sbi)
    if len(rep) < len(nfs):
        raise RuntimeError("captured %d NF registrations, expected %d" % (len(rep), len(nfs)))
    rep = rep[:len(nfs)]
    # windows: [first SBI SYN .. first reply] (the SCP, or the single NF) and, with several NFs,
    # [first request of the others .. last reply] - process start-up gaps are not counted
    wins = [(t0, rep[0][1])]
    if len(rep) > 1:
        wins.append((min(p for p, _ in rep[1:]), max(r for _, r in rep[1:])))
    row["scp_reg_ms"] = "%.3f" % ((wins[0][1] - wins[0][0]) * 1000)
    if len(wins) > 1:
        row["cp_reg_ms"] = "%.3f" % ((wins[1][1] - wins[1][0]) * 1000)
    row["reg_ms"] = "%.3f" % (sum(b - a for a, b in wins) * 1000)
    row["nf_start_to_reg_ms"] = "%.3f" % ((t_end - t_nf) * 1000)

    def count(pk):
        n = b = 0
        for a_, b_ in wins:
            x, y = window(pk, a_ - 0.0005, b_ + 0.0001)
            n, b = n + x, b + y
        return n, b
    if tls:
        outer = packets(lan, "tcp.port==%d" % node.port)
        sp, sb = window(outer, 0, t_up)
        rp, rb = count(outer)
        ip_, ib = count(packets(inner))
        row.update(inner_reg_pkts=ip_, inner_reg_bytes=ib)
    else:
        sp = sb = 0
        rp, rb = count(packets(lan, "tcp.port==7777"))
        row["tunnel_ms"] = "0"
    row["total_ms"] = "%.3f" % (float(row["tunnel_ms"]) + float(row["reg_ms"]))
    row.update(setup_pkts=sp, setup_bytes=sb, reg_pkts=rp, reg_bytes=rb, total_pkts=sp + rp, total_bytes=sb + rb,
               ok=1)
    return row


def ue_run(node, cfg, k):
    tls = node.uses("C", cfg)                     # tunnel between UE and gNB in this layout
    row = {"time": "%.3f" % now(), "label": cfg["label"], "run": k}
    g = node.ipof("gnb")
    lan = node.capture_start("lan", iface=node.cap_iface("gnb"), bpf="host " + g)
    t_up = None
    if tls:
        tr, t_up = node.start_client("C", cfg, os.path.join(node.work, "tunnel_runs.csv"))
        row.update(tunnel_ms=tr["total_ms"], tunnel_tls_ms=tr["tls_ms"], tunnel_pq_ms=tr["pq_ms"])
    y = node.ue_config(cfg)
    lg = os.path.join(node.work, "ue.log")
    t_proc = now()
    p = subprocess.Popen([os.path.join(node.uer, "build", "nr-ue"), "-c", y], cwd=node.work,
                         stdout=open(lg, "w"), stderr=subprocess.STDOUT)
    node.procs.append(("ue", p))
    ok = wait_for(lambda: lines_with(lg, r"Initial Registration is successful")
                  or lines_with(lg, r"(?i)registration.*(reject|fail)"), 30, "UE registration (%s)" % tail(lg, 3))
    time.sleep(0.2)
    node.stop(["ue"])
    node.stop(["tunnel_C_client"])
    node.capture_stop()
    if "successful" not in ok[0][1]:
        raise RuntimeError("UE: " + ok[0][1][-120:])
    t_end = ok[0][0]
    t_send = lines_with(lg, r"Sending Initial Registration")[0][0]
    t_rrc = lines_with(lg, r"RRC connection established")
    row["reg_ms"] = "%.3f" % ((t_end - t_send) * 1000)
    row["ue_start_to_reg_ms"] = "%.3f" % ((t_end - t_proc) * 1000)     # wide window, like the old Wireshark figures
    if t_rrc:
        row["rrc_to_reg_ms"] = "%.3f" % ((t_end - t_rrc[0][0]) * 1000)
    if tls:
        outer = packets(lan, "tcp.port==%d" % node.port)
        sp, sb = window(outer, 0, t_up)
        rp, rb = window(outer, t_send - 0.002, t_end + 0.01)
    else:
        sp = sb = 0
        rp, rb = window(packets(lan, "udp.port==4997"), t_send - 0.002, t_end + 0.01)
        row["tunnel_ms"] = "0"
    row["total_ms"] = "%.3f" % (float(row["tunnel_ms"]) + float(row["reg_ms"]))
    row.update(setup_pkts=sp, setup_bytes=sb, reg_pkts=rp, reg_bytes=rb, total_pkts=sp + rp, total_bytes=sb + rb,
               ok=1)
    return row


def summarise(tag):
    rows = [r for r in read_rows(tag + "_runs.csv") if r["ok"] == "1" and not r["label"].startswith("warmup")]
    labels = list(dict.fromkeys(r["label"] for r in rows))
    out = []
    num = [f for f in RUN_FIELDS if f not in ("time", "label", "run", "ok", "error", "last_nf")]
    for lab in labels:
        rs = [r for r in rows if r["label"] == lab]
        s = {"label": lab, "n": len(rs)}
        for f in num:
            v = [float(r[f]) for r in rs if r.get(f) not in ("", None)]
            if v:
                m = statistics.mean(v)
                sd = statistics.stdev(v) if len(v) > 1 else 0.0
                h = 1.96 * sd / math.sqrt(len(v))
                s.update({f + "_mean": "%.3f" % m, f + "_median": "%.3f" % statistics.median(v),
                          f + "_sd": "%.3f" % sd, f + "_ci_lo": "%.3f" % (m - h), f + "_ci_hi": "%.3f" % (m + h)})
        out.append(s)
    if out:
        keys = list(dict.fromkeys(k for s in out for k in s))
        with open(tag + "_summary.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            w.writerows(out)
        print("\n%-40s %4s %12s %12s %12s %10s %10s" % ("configuration", "n", "tunnel ms", "reg ms", "total ms",
                                                         "pkts", "bytes"))
        for s in out:
            print("%-40s %4d %12s %12s %12s %10s %10s" % (s["label"], s["n"], s.get("tunnel_ms_mean", ""),
                  s.get("reg_ms_mean", ""), s.get("total_ms_mean", ""), s.get("total_pkts_mean", ""),
                  s.get("total_bytes_mean", "")))
        print("wrote %s_summary.csv and %s_runs.csv" % (tag, tag))


def runner(a, scenario):
    a.nfs = getattr(a, "nfs", "cp")
    a.nf_list = getattr(a, "nf_list", None)
    tb = json.load(open(a.testbed))
    me = "cp" if scenario == "nrf" else "ue"
    node = Node(tb, me)
    remotes = {r: Remote(tb, r) for r in (["nrf"] if scenario == "nrf" else ["nrf", "cp", "gnb"])}
    cfgs = cfg_list(a)
    scen = "ue" if scenario == "ue" else ("nrf-scp" if (a.nfs == "scp" and not a.nf_list) else "nrf-cp")
    problems = ["%s: %s" % (me, p) for p in preflight(node, scen, cfgs)]
    for r in remotes.values():
        problems += ["%s: %s" % (r.role, p) for p in r.call(cmd="check", scenario=scen, cfgs=cfgs)["problems"]]
    if problems:
        print("Fix these first:\n  " + "\n  ".join(problems))
        if not a.force:
            sys.exit(1)
    if a.check_only:
        print("all checks passed" if not problems else "")
        return
    nfs = ["scp"] if (scenario == "nrf" and a.nfs == "scp") else CP_NFS
    if scenario == "nrf" and a.nf_list:
        nfs = a.nf_list
    out = a.tag + "_runs.csv"
    core = a.tag + "_core_tunnels.csv"
    try:
        for cfg in cfgs:
            print("===== %s" % cfg["label"], flush=True)
            try:
                for r in ("nrf", "cp", "gnb"):
                    if r in remotes:
                        rep = remotes[r].call(cmd="up", scenario=scenario, cfg=cfg)
                        for tid, tr in rep.get("tunnels", {}).items():
                            write_core(core, cfg["label"], tid, tr)
            except RuntimeError as e:
                print("  configuration failed to come up: %s" % e, flush=True)
                continue
            ok, rows_cfg = 0, []
            for k in range(1, a.warmup + a.runs + 1):
                c = dict(cfg, label=("warmup_" if k <= a.warmup else "") + cfg["label"])
                try:
                    row = nrf_run(node, c, nfs, k) if scenario == "nrf" else ue_run(node, c, k)
                    ok += k > a.warmup
                except Exception as e:
                    node.down()
                    row = {"time": "%.3f" % now(), "label": c["label"], "run": k, "ok": 0,
                           "error": "%s: %s" % (type(e).__name__, str(e)[:300])}
                    print("  run %d failed: %s" % (k, row["error"]), flush=True)
                rows_cfg.append(row)
                time.sleep(a.gap)
            if scenario == "ue":
                win = remotes["cp"].call(cmd="windows")["windows"]
                good = [r for r in rows_cfg if r.get("ok") == 1]
                if len(win) == len(good):
                    for r, w in zip(good, win):
                        r.update(w)
                else:
                    print("  note: AMF saw %d registrations, UE %d - AMF columns left empty" % (len(win), len(good)))
            for r in rows_cfg:
                write_row(out, r)
            print("  %d/%d runs ok" % (ok, a.runs), flush=True)
    finally:
        node.down()
        for r in remotes.values():
            try:
                r.call(cmd="down")
            except Exception:
                pass
    summarise(a.tag)


class Supervisor:
    """Keeps a tunnel client running, as systemd Restart=always would: restarts it whenever it exits."""
    def __init__(self, node, tid, cfg, timing, delay=0.5):
        import threading
        self.node, self.tid, self.cfg, self.timing, self.delay = node, tid, cfg, timing, delay
        self.exits, self.proc, self.stop_ = [], None, threading.Event()
        self.t = threading.Thread(target=self.run, daemon=True)
        self.t.start()

    def run(self):
        while not self.stop_.is_set():
            cmd, env, log = self.node.client_cmd(self.tid, self.cfg, self.timing)
            self.proc = subprocess.Popen(cmd, cwd=self.node.src, env=env, stdout=open(log, "a"),
                                         stderr=subprocess.STDOUT)
            code = self.proc.wait()
            if self.stop_.is_set():
                break
            self.exits.append((now(), code))
            time.sleep(self.delay)

    def tunnel_ups(self):
        """Epoch times at which a tunnel set-up completed."""
        out = []
        for r in read_rows(self.timing):
            try:
                if r.get("ok") == "1":
                    out.append(float(r["time"]))           # the row is written when the tunnel is up
            except (KeyError, ValueError):
                pass
        return out

    def close(self):
        self.stop_.set()
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def nrf_count(addr, timeout=0.5):
    """Number of NF instances the NRF lists (NFListRetrieval), or None if the NRF cannot be reached."""
    r = subprocess.run(["curl", "-s", "--http2-prior-knowledge", "-m", str(timeout), "-H", "User-Agent: SCP",
                        "-H", "Accept: application/json", "http://%s:7777/nnrf-nfm/v1/nf-instances" % addr],
                       capture_output=True, text=True)
    if r.returncode != 0 or '"_links"' not in r.stdout:
        return None
    return len([h for h in re.findall(r'"href":\s*"([^"]+)"', r.stdout) if not h.endswith("(null)")])


def restart_test(a):
    tb = json.load(open(a.testbed))
    node = Node(tb, "cp")
    nrf = Remote(tb, "nrf")
    nrf.call(cmd="ping")
    tls = a.alg != "notls"
    cfg = {"alg": a.alg, "kex": a.kex if tls else "", "mode": a.mode, "certs": a.certs,
           "label": a.alg if not tls else "%s__%s" % (a.alg, a.kex) + ("" if a.mode == "none" else "__" + a.mode)}
    nfs = a.nf_list or CP_NFS
    addr = node.addrs(cfg)["NRF"]
    out = a.tag + "_restart.csv"
    timing = os.path.join(node.work, "restart_tunnel.csv")
    if os.path.exists(timing):
        os.remove(timing)
    sup = None
    nip = node.ipof("nrf")
    block = [["iptables", "-w", "-I", "OUTPUT", "-d", nip, "-j", "DROP"], ["iptables", "-w", "-I", "INPUT", "-s", nip, "-j", "DROP"]]
    unblock = [["iptables", "-w", "-D", "OUTPUT", "-d", nip, "-j", "DROP"], ["iptables", "-w", "-D", "INPUT", "-s", nip, "-j", "DROP"]]
    fields = ["time", "label", "scenario", "rep", "outage_s", "tunnel_dropped", "detect_s", "tunnel_up_s",
              "sbi_restored_s", "all_registered_s", "nrf_crashed", "note"]
    try:
        print("===== %s: bringing up NRF side, tunnel, %d NFs" % (cfg["label"], len(nfs)), flush=True)
        nrf.call(cmd="up", scenario="nrf", cfg=cfg, watchdog=True)
        if tls:
            sup = Supervisor(node, "A", cfg, timing)
            wait_for(lambda: sup.tunnel_ups() and os.path.exists("/sys/class/net/pqa"), 60, "tunnel A")
        node.wait_registered(node.start_o5g(["scp"], cfg))
        node.wait_registered(node.start_o5g([n for n in nfs if n != "scp"], cfg))
        time.sleep(2)
        expected = wait_for(lambda: nrf_count(addr), 30, "NRF list")
        print("steady state: NRF lists %d NF instances" % expected, flush=True)
        for scen in a.scenarios:
            if scen in ("client-crash", "server-restart") and not tls:     # no tunnel to crash or restart
                continue
            for k in range(1, a.reps + 1):
                try:
                    wait_for(lambda: nrf_count(addr) == expected, 120, "steady state before the next event")
                except RuntimeError as e:
                    print("  %s %d: %s" % (scen, k, e), flush=True)
                n_exit, n_up = (len(sup.exits), len(sup.tunnel_ups())) if sup else (0, 0)
                n_crash = len(nrf.call(cmd="crashes")["crashes"])
                t0 = now()
                outage = 0
                if scen.startswith("outage"):
                    outage = a.short if scen == "outage-short" else a.long
                    for c in block:
                        subprocess.run(c, check=True)
                    time.sleep(outage)
                    for c in unblock:
                        subprocess.run(c, check=True)
                elif scen == "client-crash":
                    os.kill(sup.proc.pid, signal.SIGKILL)
                elif scen == "nrf-restart":
                    nrf.call(cmd="restart_nrf")
                elif scen == "server-restart":
                    nrf.call(cmd="restart_server")
                t_ref = t0 + outage                    # outages: measured from the moment traffic flows again
                t_sbi = t_all = None
                while now() - t_ref < a.max_wait:
                    c = nrf_count(addr)
                    if c is not None and t_sbi is None:
                        t_sbi = now()
                    if c == expected and t_all is None and (scen != "nrf-restart" or now() - t0 > 1):
                        t_all = now()
                        break
                    time.sleep(0.1)
                ex = sup.exits[n_exit:] if sup else []
                crashes = nrf.call(cmd="crashes")["crashes"][n_crash:]
                ups = [u for u in (sup.tunnel_ups()[n_up:] if sup else []) if u > t0]
                row = {"time": "%.3f" % t0, "label": cfg["label"], "scenario": scen, "rep": k, "outage_s": outage,
                       "tunnel_dropped": int(bool(ex)),
                       "detect_s": "%.2f" % (ex[0][0] - t0) if ex else "",
                       "tunnel_up_s": "%.2f" % (ups[0] - t_ref) if ups else "",
                       "sbi_restored_s": "%.2f" % (t_sbi - t_ref) if t_sbi else "",
                       "all_registered_s": "%.2f" % (t_all - t_ref) if t_all else "",
                       "nrf_crashed": len(crashes),
                       "note": ("" if t_all else "not recovered within %ds; " % a.max_wait) +
                               "".join("NRF crashed %.1f s after the event (status %s), restarted by watchdog; " % (
                                   c["time"] - t0, c["status"]) for c in crashes)}
                new = not os.path.exists(out)
                with open(out, "a", newline="") as f:
                    w = csv.DictWriter(f, fieldnames=fields)
                    if new:
                        w.writeheader()
                    w.writerow(row)
                print("  %-15s %d  dropped=%s detect=%s tunnel_up=%s sbi=%s all=%s crash=%d %s" % (
                    scen, k, row["tunnel_dropped"], row["detect_s"] or "-", row["tunnel_up_s"] or "-",
                    row["sbi_restored_s"] or "-", row["all_registered_s"] or "-", len(crashes), row["note"]),
                    flush=True)
    finally:
        for c in unblock:
            subprocess.run(c, stderr=subprocess.DEVNULL)
        if sup:
            sup.close()
        node.down()
        try:
            nrf.call(cmd="down")
        except Exception:
            pass
    print("wrote " + out)


def write_core(path, label, tid, tr):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        if new:
            w.writerow(["label", "tunnel", "ok", "tcp_ms", "tls_ms", "pq_ms", "total_ms", "group"])
        w.writerow([label, tid, tr.get("ok"), tr.get("tcp_ms"), tr.get("tls_ms"), tr.get("pq_ms"),
                    tr.get("total_ms"), tr.get("group")])


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("agent")
    g.add_argument("--testbed", required=True)
    g.add_argument("--role", required=True, choices=["nrf", "cp", "gnb"])
    for name in ("nrf-reg", "ue-reg"):
        r = sub.add_parser(name)
        r.add_argument("--testbed", required=True)
        r.add_argument("--certs", default="certs/oqs")
        r.add_argument("--algs", nargs="+", required=True, help="'notls' = no tunnel (baseline)")
        r.add_argument("--kexes", nargs="+", default=["classical_kex", "hybrid_kex"], choices=list(GROUPS))
        r.add_argument("--modes", nargs="+", default=["none"], choices=["none", "classical", "both"])
        r.add_argument("--runs", type=int, default=100)
        r.add_argument("--warmup", type=int, default=3)
        r.add_argument("--gap", type=float, default=0.3)
        r.add_argument("--tag", required=True)
        r.add_argument("--check-only", action="store_true", help="only run the pre-flight checks on every machine")
        r.add_argument("--force", action="store_true", help="run even if a check fails")
        if name == "nrf-reg":
            r.add_argument("--nfs", choices=["scp", "cp"], default="scp", help="scp = NRF-SCP, cp = all CP functions")
            r.add_argument("--nf-list", nargs="+", help="explicit NF list (overrides --nfs)")
    r = sub.add_parser("restart-test", help="tunnel / NRF failure and recovery (run on the CP machine)")
    r.add_argument("--testbed", required=True)
    r.add_argument("--certs", default="certs/oqs")
    r.add_argument("--alg", default="falcon512", help="'notls' = no tunnel (only the NRF restart applies)")
    r.add_argument("--kex", default="hybrid_kex", choices=list(GROUPS))
    r.add_argument("--mode", default="none", choices=["none", "classical", "both"])
    r.add_argument("--nf-list", nargs="+")
    r.add_argument("--scenarios", nargs="+", default=["outage-short", "outage-long", "client-crash", "nrf-restart",
                                                       "server-restart"])
    r.add_argument("--reps", type=int, default=5)
    r.add_argument("--short", type=float, default=5, help="short outage, s")
    r.add_argument("--long", type=float, default=30, help="long outage, s")
    r.add_argument("--max-wait", type=float, default=180)
    r.add_argument("--tag", required=True)
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run with sudo (TUN devices, captures)")
    if a.cmd == "agent":
        agent(a)
    elif a.cmd == "restart-test":
        restart_test(a)
    else:
        runner(a, "nrf" if a.cmd == "nrf-reg" else "ue")


if __name__ == "__main__":
    main()
