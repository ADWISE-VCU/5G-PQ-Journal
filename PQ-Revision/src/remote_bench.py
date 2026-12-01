#!/usr/bin/env python3
"""
remote_bench.py - the local_matrix.sh measurements across two machines (local testbed or cloud).

Server machine (from the tunnel's src/ directory, as root because of the TUN device):
  sudo env PY=... python remote_bench.py controller --allow <client-ip> --certs certs/hybrid \
       --providers default oqsprovider
Client machine (same src/ layout and the SAME certificate folders, copied from the server):
  sudo env PQ_TPM_TCTI=... python remote_bench.py run --server <server-ip> --certs certs/hybrid \
       --providers default oqsprovider --algs ecdsa-p256+mldsa65 --kexes classical_kex hybrid_kex \
       --modes classical both --runs 100 --tag lab

The controller listens on TCP 47000 and, for one configuration at a time, starts the
handshake server on 47001 and the tunnel server on 47002. It only accepts commands
from --allow and only runs the fixed server programs of this folder with algorithm,
key-exchange and mode values it validates. Open ports 47000-47002 between the two
machines (on GCP: a firewall rule for tcp:47000-47002 from the client's address).

Benchmark mode: neither side changes routes, DNS or iptables (PQ_LOCAL_TEST=1); the
tunnel is brought up, timed and torn down. tcp_ms in every CSV is the TCP connect
time, i.e. one network round trip, reported next to the cryptographic stages.
"""
import argparse
import csv
import json
import math
import os
import shutil
import socket
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pq_tls  # noqa: E402

CTRL_PORT, HS_PORT, TUN_PORT = 47000, 47001, 47002
KEX_GROUPS = {"classical_kex": "X25519", "hybrid_kex": "X25519MLKEM768"}
MODES = ("none", "classical", "both")
SERVER_NAME = "strangebit.com"


def label_of(alg, kex, mode, tpm):
    lab = "%s__%s" % (alg, kex)
    if mode != "none":
        lab += "__" + mode
    if tpm:
        lab += "__tpm"
    return lab


def write_policy(path, kex, providers):
    with open(path, "w") as f:
        f.write(pq_tls.policy_text(KEX_GROUPS[kex], None, providers))


def wait_port(host, port, t=15):
    end = time.time() + t
    while time.time() < end:
        s = socket.socket()
        s.settimeout(0.3)
        try:
            if s.connect_ex((host, port)) == 0:
                return True
        finally:
            s.close()
        time.sleep(0.1)
    return False


# ------------------------------------------------------------------ server side
class Controller:
    def __init__(self, a):
        self.a = a
        self.procs = []
        self.work = os.path.abspath(a.work)
        os.makedirs(self.work, exist_ok=True)

    def stop_all(self):
        for p in self.procs:
            p.terminate()
        for p in self.procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
        self.procs = []

    def start(self, req):
        a = self.a
        alg, kex, mode, tpm = req["alg"], req["kex"], req["mode"], bool(req.get("tpm"))
        d = os.path.join(os.path.abspath(a.certs), alg)
        if "/" in alg or ".." in alg or not os.path.isfile(os.path.join(d, "server.pem")):
            raise ValueError("unknown algorithm folder %r" % alg)
        if kex not in KEX_GROUPS or mode not in MODES:
            raise ValueError("bad key exchange or mode")
        self.stop_all()
        lab = label_of(alg, kex, mode, tpm)
        pol = os.path.join(self.work, "policy_%s.cnf" % kex)
        write_policy(pol, kex, a.providers)
        reg = os.path.join(self.work, "ak_registry.json")
        with open(reg, "w") as f:
            json.dump(req.get("registry") or {}, f)
        env = dict(os.environ, OPENSSL_CONF=pol, PQ_LOCAL_TEST="1")
        py = a.py
        log = lambda n: open(os.path.join(self.work, "%s_%s.log" % (n, lab)), "w")
        if mode == "none":
            hs = [py, "-u", os.path.join(HERE, "hs_bench.py"), "server", "--bind", "0.0.0.0", "--port", str(HS_PORT),
                  "--cert", os.path.join(d, "server.pem"), "--key", os.path.join(d, "server.key"),
                  "--ca", os.path.join(d, "ca.pem")]
        else:
            hs = [py, "-u", os.path.join(HERE, "hybrid_tls.py"), "server", "--bind", "0.0.0.0", "--port", str(HS_PORT),
                  "--dir", d, "--mode", mode, "--policy", "strict"]
            if tpm:
                hs += ["--attest", "required", "--ak-registry", reg]
        self.procs.append(subprocess.Popen(hs, env=env, stdout=log("hs_server"), stderr=subprocess.STDOUT, cwd=HERE))
        cfg = os.path.join(self.work, "server_config.py")
        with open(cfg, "w") as f:
            f.write("config = %r\n" % {
                "TUN_ADDRESS": "10.200.0.1", "TUN_NETMASK": "255.255.255.0", "LISTEN_ADDRESS": "0.0.0.0",
                "LISTEN_PORT": TUN_PORT, "TUN_NAME": "pqs0", "TUN_MTU": 1500, "BUFFER_SIZE": 1500,
                "CERTIFICATE_CHAIN": os.path.join(d, "server.pem"), "PRIVATE_KEY": os.path.join(d, "server.key"),
                "CA_CERTIFICATE": os.path.join(d, "ca.pem"), "PQ_KEY": os.path.join(d, "server.pqkey"),
                "AK_REGISTRY": reg, "EVENT_LOG": os.path.join(self.work, "server_events.csv"),
                "SALT": "WH!{*ewP]x}0RHoP9k|nu_L(R9jm*/:i"})
        tenv = dict(env, PQ_CONFIG=cfg, PQ_HYBRID_MODE=("off" if mode in ("none", "classical") else mode),
                    PQ_HYBRID_POLICY="strict", PQ_ATTEST_POLICY="required" if tpm else "off")
        self.procs.append(subprocess.Popen([py, "-u", os.path.join(HERE, "server", "server_pq.py")], env=tenv,
                                           stdout=log("tunnel_server"), stderr=subprocess.STDOUT, cwd=HERE))
        if not (wait_port("127.0.0.1", HS_PORT) and wait_port("127.0.0.1", TUN_PORT)):
            self.stop_all()
            raise RuntimeError("servers did not start; see %s" % self.work)
        return lab

    def serve(self):
        a = self.a
        ls = socket.socket()
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((a.bind, CTRL_PORT))
        ls.listen(4)
        print("controller on %s:%d, accepting commands from %s; servers on %d/%d; logs in %s" % (
            a.bind, CTRL_PORT, a.allow, HS_PORT, TUN_PORT, self.work), flush=True)
        try:
            while True:
                c, addr = ls.accept()
                if addr[0] not in a.allow:
                    print("refused control connection from", addr[0], flush=True)
                    c.close()
                    continue
                f = c.makefile("rw")
                for line in f:
                    cmd, _, arg = line.strip().partition(" ")
                    try:
                        if cmd == "START":
                            lab = self.start(json.loads(arg))
                            print("started", lab, flush=True)
                            f.write("READY %s\n" % lab)
                        elif cmd == "STOP":
                            self.stop_all()
                            f.write("STOPPED\n")
                        elif cmd == "PING":
                            f.write("PONG %s\n" % pq_tls.active_policy()["openssl"])
                        else:
                            f.write("ERROR unknown command\n")
                    except Exception as e:                     # noqa: BLE001
                        f.write("ERROR %s\n" % str(e).replace("\n", " ")[:300])
                    f.flush()
                c.close()
        finally:
            self.stop_all()


# ------------------------------------------------------------------ client side
def ctrl(server, msg):
    s = socket.create_connection((server, CTRL_PORT), timeout=60)
    f = s.makefile("rw")
    f.write(msg + "\n")
    f.flush()
    ans = f.readline().strip()
    s.close()
    if not ans or ans.startswith("ERROR"):
        raise RuntimeError("controller: %s" % (ans or "no answer"))
    return ans


def stats(v):
    if not v:
        return dict(n=0, mean="", median="", sd="", ci_lo="", ci_hi="")
    m = statistics.mean(v)
    sd = statistics.stdev(v) if len(v) > 1 else 0.0
    h = 1.96 * sd / math.sqrt(len(v))
    f = lambda x: "%.3f" % x
    return dict(n=len(v), mean=f(m), median=f(statistics.median(v)), sd=f(sd), ci_lo=f(m - h), ci_hi=f(m + h))


def run(a):
    py = a.py
    certs = os.path.abspath(a.certs)
    work = os.path.abspath(a.work)
    os.makedirs(work, exist_ok=True)
    print("controller says:", ctrl(a.server, "PING"))
    print("local TLS library:", pq_tls.active_policy()["openssl"])
    hs_csv, tn_csv = "%s_hs.csv" % a.tag, "%s_tunnel.csv" % a.tag
    stamp = time.strftime("%Y%m%d_%H%M%S")
    for fpath in (hs_csv, tn_csv, "%s_summary.csv" % a.tag):
        if os.path.exists(fpath):
            os.rename(fpath, fpath + "." + stamp + ".bak")
    labels = []
    for alg in a.algs:
        d = os.path.join(certs, alg)
        if not os.path.isfile(os.path.join(d, "client.pem")):
            print("no certificates under %s - skipping (copy the certs folder from the server)" % d)
            continue
        for kex in a.kexes:
            for mode in a.modes:
                tpm = bool(a.tpm) and mode == "both"
                lab = label_of(alg, kex, mode, tpm)
                pol = os.path.join(work, "policy_%s.cnf" % kex)
                write_policy(pol, kex, a.providers)
                env = dict(os.environ, OPENSSL_CONF=pol, PQ_LOCAL_TEST="1")
                pqkey, registry = os.path.join(d, "client.pqkey"), {}
                if tpm:
                    pqkey = os.path.join(d, "client_tpm.pqkey")
                    regf = os.path.join(d, "ak_registry.json")
                    if not os.path.exists(pqkey):
                        shutil.copy(os.path.join(d, "client.pqkey"), os.path.join(d, "client_tpm_src.pqkey"))
                        subprocess.run([py, os.path.join(HERE, "tpm_keystore.py"), "protect", "--in",
                                        os.path.join(d, "client_tpm_src.pqkey"), "--out", pqkey, "--pcrs", a.tpm_pcrs,
                                        "--with-ak"], check=True, env=env)
                        subprocess.run([py, os.path.join(HERE, "tpm_keystore.py"), "enroll", "--key", pqkey,
                                        "--registry", regf], check=True, env=env)
                    registry = json.load(open(regf))
                print("\n===== %s =====" % lab, flush=True)
                ctrl(a.server, "START " + json.dumps({"alg": alg, "kex": kex, "mode": mode, "tpm": tpm,
                                                      "registry": registry}))
                try:
                    # (a) handshake only
                    if mode == "none":
                        cmd = [py, os.path.join(HERE, "hs_bench.py"), "client", "--host", a.server, "--port",
                               str(HS_PORT), "--server-name", SERVER_NAME, "--ca", os.path.join(d, "ca.pem"),
                               "--cert", os.path.join(d, "client.pem"), "--key", os.path.join(d, "client.key")]
                    else:
                        cmd = [py, os.path.join(HERE, "hybrid_tls.py"), "client", "--host", a.server, "--port",
                               str(HS_PORT), "--dir", d, "--mode", mode, "--policy", "strict", "--pqkey", pqkey]
                        if tpm:
                            cmd.append("--attest")
                    r = subprocess.run(cmd + ["--runs", str(a.runs), "--label", lab, "--log", hs_csv], env=env,
                                       capture_output=True, text=True, cwd=HERE)
                    print("\n".join(l for l in r.stdout.splitlines() if l.startswith(("success", "tls=", "bytes_out",
                                                                                     "hs_ms", "total_ms", "reason"))))
                    # (b) tunnel set-up
                    cfg = os.path.join(work, "client_config.py")
                    with open(cfg, "w") as f:
                        f.write("config = %r\n" % {
                            "SERVER_IP": a.server, "SERVER_PORT": TUN_PORT, "USERNAME": a.username,
                            "PASSWORD": a.password, "TUN_NAME": "pqc0", "SERVER_HOSTNAME": SERVER_NAME,
                            "CA_CERTIFICATE": os.path.join(d, "ca.pem"), "CLIENT_CERT": os.path.join(d, "client.pem"),
                            "CLIENT_KEY": os.path.join(d, "client.key"), "PQ_KEY": pqkey,
                            "TIMING_LOG": os.path.abspath(tn_csv), "BUFFER_SIZE": 1500,
                            "DEFAULT_GW": "127.0.0.1", "DNS_SERVER": "127.0.0.1"})
                    tenv = dict(env, PQ_CONFIG=cfg, PQ_EXIT_AFTER_SETUP="1",
                                PQ_HYBRID_MODE=("off" if mode in ("none", "classical") else mode),
                                PQ_HYBRID_POLICY="strict", PQ_ATTEST="1" if tpm else "")
                    for i in range(a.runs + 3):
                        tenv["PQ_LABEL"] = ("warmup_" + lab) if i < 3 else lab
                        subprocess.run([py, os.path.join(HERE, "client", "client_pq.py")], env=tenv, cwd=HERE,
                                       stdout=subprocess.DEVNULL, stderr=open(os.path.join(work, "client_errors.log"),
                                                                              "a"), timeout=120)
                        time.sleep(a.gap)
                    rows = [x for x in csv.DictReader(open(tn_csv)) if x["label"] == lab] if os.path.exists(tn_csv) else []
                    print("tunnel set-ups done: %d/%d" % (sum(x["ok"] == "1" for x in rows), a.runs), flush=True)
                finally:
                    ctrl(a.server, "STOP")
                labels.append(lab)
    summarize(a.tag, hs_csv, tn_csv, labels)


def summarize(tag, hs_csv, tn_csv, labels):
    hs = list(csv.DictReader(open(hs_csv))) if os.path.exists(hs_csv) else []
    tn = list(csv.DictReader(open(tn_csv))) if os.path.exists(tn_csv) else []
    out = []
    for lab in labels:
        parts = lab.split("__")
        h = [r for r in hs if r["label"] == lab and r["ok"] == "1"]
        t = [r for r in tn if r["label"] == lab and r["ok"] == "1"]
        row = {"algorithm": parts[0], "key_exchange": KEX_GROUPS.get(parts[1], parts[1]),
               "verification": "+".join(parts[2:]),
               "hs_bytes_client_to_server": h[0]["bytes_out"] if h else "",
               "hs_bytes_server_to_client": h[0]["bytes_in"] if h else ""}
        hcol = "confirm_ms" if h and "confirm_ms" in h[0] else "total_ms"
        for name, rows, col in (("rtt_tcp", h, "tcp_ms"), ("hs", h, hcol), ("tunnel_tls", t, "tls_ms"),
                                ("tunnel_pq", t, "pq_ms"), ("tunnel_total", t, "total_ms"),
                                ("tunnel_unseal", t, "unseal_ms"), ("tunnel_attest", t, "attest_ms")):
            for k, v in stats([float(r[col]) for r in rows if r.get(col)]).items():
                row["%s_%s" % (name, k)] = v
        out.append(row)
    if not out:
        print("no results")
        return
    with open("%s_summary.csv" % tag, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        w.writerows(out)
    print("\n%-28s %-15s %7s %7s | %-9s | %-24s | %-24s" % ("algorithm", "key exchange", "bytes>", "bytes<", "rtt ms",
                                                           "handshake ms mean (sd) n", "tunnel ms mean (sd) n"))
    for r in out:
        print("%-28s %-15s %7s %7s | %9s | %8s (%6s) %-6s | %8s (%6s) %s" % (
            (r["algorithm"] + (" " + r["verification"] if r["verification"] else ""))[:28], r["key_exchange"],
            r["hs_bytes_client_to_server"], r["hs_bytes_server_to_client"], r["rtt_tcp_median"],
            r["hs_mean"], r["hs_sd"], r["hs_n"], r["tunnel_total_mean"], r["tunnel_total_sd"], r["tunnel_total_n"]))
    print("\nwrote %s_summary.csv (plus %s and %s with every run)" % (tag, hs_csv, tn_csv))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n in ("controller", "run"):
        p = sub.add_parser(n)
        p.add_argument("--certs", required=True, help="certificate folder with one sub-folder per algorithm/set")
        p.add_argument("--providers", nargs="*", default=None)
        p.add_argument("--py", default=os.environ.get("PY", sys.executable))
        p.add_argument("--work", default="remote_work")
    c = sub.choices["controller"]
    c.add_argument("--bind", default="0.0.0.0")
    c.add_argument("--allow", nargs="+", required=True, help="client machine address(es)")
    r = sub.choices["run"]
    r.add_argument("--server", required=True)
    r.add_argument("--algs", nargs="+", required=True)
    r.add_argument("--kexes", nargs="+", default=["classical_kex", "hybrid_kex"], choices=list(KEX_GROUPS))
    r.add_argument("--modes", nargs="+", default=["none"], choices=MODES,
                   help="none = plain certificates; classical/both = hybrid certificate verification modes")
    r.add_argument("--tpm", type=int, default=0, help="1: client PQ key in the TPM + attestation (mode both)")
    r.add_argument("--tpm-pcrs", default="sha256:7")
    r.add_argument("--runs", type=int, default=100)
    r.add_argument("--gap", type=float, default=0.2)
    r.add_argument("--tag", default="remote")
    r.add_argument("--username", default="dmitriy")
    r.add_argument("--password", default="test")
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root (the tunnel creates TUN devices)")
    if a.cmd == "controller":
        Controller(a).serve()
    else:
        run(a)


if __name__ == "__main__":
    sys.exit(main())
