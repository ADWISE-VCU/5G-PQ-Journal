#!/usr/bin/env python3
"""
hybrid_tests.py - security tests for hybrid certificates, verification modes,
downgrade policy and the PQ proof of possession (reviewer comments 4, 5, 12).

Adversary model used for the forged certificates: a quantum adversary (A3) who
has recovered the CA's CLASSICAL private key and therefore can produce valid
classical signatures, but cannot forge the PQ scheme.

Usage (from the tunnel's src/ directory, no root needed):
  python hybrid_tests.py --set certs/hybrid/ecdsa-p256+mldsa65 --legacy-openssl /usr/bin/openssl
Writes hybrid_tests.csv (one row per test) and prints a PASS/FAIL table.
"""
import argparse
import csv
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hybrid_cert as hc  # noqa: E402
import pq_tls  # noqa: E402
import pyoqs  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

PY = sys.executable
TLS = os.path.join(HERE, "hybrid_tls.py")
HSB = os.path.join(HERE, "hs_bench.py")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, t=10):
    end = time.time() + t
    while time.time() < end:
        s = socket.socket()
        s.settimeout(0.2)
        if s.connect_ex(("127.0.0.1", port)) == 0:
            s.close()
            return True
        s.close()
        time.sleep(0.1)
    return False


class Server:
    def __init__(self, args, env, log):
        self.port = free_port()
        self.log = log
        self.p = subprocess.Popen([*args, "--port", str(self.port)] + (["--bind", "127.0.0.1"]),
                                  env=env, stdout=open(log, "w"), stderr=subprocess.STDOUT)
        if not wait_port(self.port):
            raise RuntimeError("server did not start: " + open(log).read()[-400:])

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()

    def last_reason(self):
        lines = [l for l in open(self.log).read().splitlines() if l.startswith("REJECTED")]
        return lines[-1][9:] if lines else ""


def hybrid_client(d, port, mode, policy, env, extra=()):
    r = subprocess.run([PY, TLS, "client", "--dir", d, "--host", "127.0.0.1", "--port", str(port),
                        "--mode", mode, "--policy", policy, "--runs", "1", "--warmup", "0", *extra],
                       env=env, capture_output=True, text=True, timeout=60)
    out = r.stdout
    if "outcomes=['hybrid']" in out:
        return "accept-hybrid", ""
    if "outcomes=['classical-only']" in out:
        return "accept-classical-only", ""
    reason = [l[8:] for l in out.splitlines() if l.startswith("reason:")]
    return "reject", (reason[0] if reason else (r.stderr.strip().splitlines() or [""])[-1])


def legacy_client(openssl, d, port, cert=None, key=None, require_reply=True):
    """Unmodified OpenSSL command-line client: classical X25519, classical verification only."""
    cmd = [openssl, "s_client", "-connect", "127.0.0.1:%d" % port, "-servername", "strangebit.com",
           "-CAfile", os.path.join(d, "ca.pem"), "-verify_return_error", "-tls1_3", "-groups", "X25519",
           "-cert", cert or os.path.join(d, "client.pem"), "-key", key or os.path.join(d, "client.key")]
    p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, env={k: v for k, v in os.environ.items() if k != "OPENSSL_CONF"})
    try:
        p.stdin.write("HELLO\n")
        p.stdin.flush()
        time.sleep(1.0)                      # give the server time to answer before EOF on stdin
        out = p.communicate(timeout=15)[0]
    except subprocess.TimeoutExpired:
        p.kill()
        out = p.communicate()[0]
    replied = re.search(r"^K(DONE)?$", out, re.M) is not None   # server's one-byte "K" confirmation
    ok = "Verify return code: 0 (ok)" in out and (replied or not require_reply)
    if ok:
        return "accept-classical-only", ""
    err = [l for l in out.splitlines() if "error" in l.lower() or "Verify return code" in l or "alert" in l]
    return "reject", (err[0].strip()[:150] if err else "no confirmation from server")


# ------------------------------------------------------------------ forged credentials
def write_cert(path, cert):
    open(path, "wb").write(cert.public_bytes(serialization.Encoding.PEM))


def build_forgeries(d, out, role="server"):
    """Server (or client) credentials forged by the quantum adversary."""
    ca = hc.load_cert(os.path.join(d, "ca.pem"))
    ca_cl = serialization.load_pem_private_key(open(os.path.join(d, "ca.key"), "rb").read(), None)
    ca_alg, ca_pk, ca_sk = hc.load_pq(os.path.join(d, "ca.pqkey"))
    genuine = hc.load_cert(os.path.join(d, role + ".pem"))
    cl_key = serialization.load_pem_private_key(open(os.path.join(d, role + ".key"), "rb").read(), None)
    alg, pk, sk = hc.load_pq(os.path.join(d, role + ".pqkey"))
    cn = genuine.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    ca_cn = ca.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    classical_kind = "rsa2048" if "RSA" in type(cl_key).__name__ else "ecdsa-p256"
    san = cn if role == "server" else None
    f = {}

    # F1: classical CA signature corrupted (PQ part intact)
    der = bytearray(genuine.public_bytes(serialization.Encoding.DER))
    der[-5] ^= 0x01
    f["F1_classical_sig_corrupt"] = (x509.load_der_x509_certificate(bytes(der)), role + ".key", role + ".pqkey")
    # F2: PQ CA signature corrupted, classical re-signed by the adversary
    f["F2_pq_sig_corrupt_classical_forged"] = (
        hc.issue(cn, cl_key, alg, pk, ca_cn, ca_cl, ca_alg, ca_sk, role, san=san,
                 alt_sig_hook=lambda s: s[:10] + bytes([s[10] ^ 1]) + s[11:]), role + ".key", role + ".pqkey")
    # F3: adversary's own classical + PQ key, classical CA signature forged, no valid PQ CA signature
    adv_cl = hc.classical_key(classical_kind)
    adv_pk, adv_sk = pyoqs.Sig(alg).keypair()
    hc.save_classical(os.path.join(out, role + "_adv.key"), adv_cl)
    hc.save_pq(os.path.join(out, role + "_adv.pqkey"), alg, adv_pk, adv_sk)
    f["F3_pq_key_substituted"] = (
        hc.issue(cn, adv_cl, alg, adv_pk, ca_cn, ca_cl, ca_alg, ca_sk, role, san=san,
                 alt_sig_hook=lambda s: os.urandom(len(s))), "@" + role + "_adv.key", "@" + role + "_adv.pqkey")
    # F4: altSignatureAlgorithm does not match the issuer's PQ key
    other = "falcon512" if ca_alg != "falcon512" else "mldsa44"
    f["F4_alt_alg_mismatch"] = (
        hc.issue(cn, cl_key, alg, pk, ca_cn, ca_cl, ca_alg, ca_sk, role, san=san, alt_alg_override=other),
        role + ".key", role + ".pqkey")
    paths = {}
    for name, (cert, key, pqkey) in f.items():
        cp = os.path.join(out, "%s_%s.pem" % (role, name))
        write_cert(cp, cert)
        resolve = lambda k: os.path.join(out, k[1:]) if k.startswith("@") else os.path.join(d, k)
        paths[name] = (cp, resolve(key), resolve(pqkey))
    return paths


# ------------------------------------------------------------------ main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", required=True, help="hybrid credential folder, e.g. certs/hybrid/ecdsa-p256+mldsa65")
    ap.add_argument("--foreign-set", help="a second, unrelated hybrid set (made automatically if omitted)")
    ap.add_argument("--legacy-openssl", default="/usr/bin/openssl")
    ap.add_argument("--providers", nargs="*", default=None, help="e.g. default oqsprovider")
    ap.add_argument("--out", default="hybrid_tests.csv")
    a = ap.parse_args()
    d = os.path.abspath(a.set)
    work = tempfile.mkdtemp(prefix="hybrid_tests_")
    pol_h = os.path.join(work, "hybrid_kex.cnf")
    pol_m = os.path.join(work, "mixed_kex.cnf")
    pol_c = os.path.join(work, "classical_kex.cnf")
    open(pol_h, "w").write(pq_tls.policy_text("X25519MLKEM768", None, a.providers))
    open(pol_m, "w").write(pq_tls.policy_text("X25519MLKEM768:X25519", None, a.providers))
    open(pol_c, "w").write(pq_tls.policy_text("X25519", None, a.providers))
    env = lambda pol: dict(os.environ, OPENSSL_CONF=pol)
    if a.foreign_set:
        foreign = os.path.abspath(a.foreign_set)
    else:
        cl, pq = os.path.basename(d).split("+")
        foreign = hc.make_set(os.path.join(work, "foreign"), cl, pq, "strangebit.com")
    fs = build_forgeries(d, work, "server")
    fc = build_forgeries(d, work, "client")
    legacy_ver = subprocess.run([a.legacy_openssl, "version"], capture_output=True, text=True,
                                env={k: v for k, v in os.environ.items() if k != "OPENSSL_CONF"}).stdout.strip()

    rows = []

    def record(tid, case, peer, expected, observed, reason, prop):
        ok = observed == expected
        rows.append({"id": tid, "case": case, "peer_under_test": peer, "expected": expected,
                     "observed": observed, "result": "PASS" if ok else "FAIL", "reason": reason,
                     "property": prop})
        print("%-4s %-5s %-58s exp=%-22s got=%-22s %s" % ("PASS" if ok else "FAIL", tid, case[:58], expected,
                                                          observed, reason[:70]), flush=True)

    def hserver(mode, policy, pol, cert=None, key=None, pqkey=None, extra=(), dd=None):
        args = [PY, TLS, "server", "--dir", dd or d, "--mode", mode, "--policy", policy]
        for flag, v in (("--cert", cert), ("--key", key), ("--pqkey", pqkey)):
            if v:
                args += [flag, v]
        return Server(args + list(extra), env(pol), os.path.join(work, "srv_%d.log" % len(rows)))

    # ---- genuine operation and legacy interoperability (comment 4)
    s = hserver("both", "strict", pol_h)
    record("T01", "genuine hybrid client (both) -> strict hybrid server", "both",
           "accept-hybrid", *hybrid_client(d, s.port, "both", "strict", env(pol_h)), "conjunctive authentication")
    record("T02", "genuine hybrid client (pq-only) -> strict hybrid server", "both",
           "accept-hybrid", *hybrid_client(d, s.port, "pq", "strict", env(pol_h)), "PQ-only verification mode")
    o, r = hybrid_client(d, s.port, "classical", "strict", env(pol_h))
    record("T03", "legacy-behaviour client (no PQ proof) -> STRICT server", "server",
           "reject", o, r or s.last_reason(), "downgrade resistance: minimum mode enforced")
    s.stop()

    s = hserver("both", "permissive", pol_m)
    o, r = legacy_client(a.legacy_openssl, d, s.port)
    record("T04", "UNMODIFIED %s s_client, hybrid creds -> permissive server" % legacy_ver.split()[0:2],
           "server", "accept-classical-only", o, r, "legacy interoperability (same credential)")
    s.stop()
    s = hserver("both", "strict", pol_m)
    o, r = legacy_client(a.legacy_openssl, d, s.port)
    record("T05", "UNMODIFIED s_client -> STRICT server", "server", "reject", o, r or s.last_reason(),
           "strict link refuses legacy peer")
    s.stop()

    port = free_port()
    legacy_srv = subprocess.Popen(
        [a.legacy_openssl, "s_server", "-accept", "127.0.0.1:%d" % port, "-cert", os.path.join(d, "server.pem"),
         "-key", os.path.join(d, "server.key"), "-CAfile", os.path.join(d, "ca.pem"), "-Verify", "1",
         "-verify_return_error", "-tls1_3", "-groups", "X25519"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,   # s_server quits on stdin EOF
        env={k: v for k, v in os.environ.items() if k != "OPENSSL_CONF"})
    wait_port(port)
    o, r = legacy_client(a.legacy_openssl, d, port, require_reply=False)
    legacy_srv.kill()
    record("T06", "UNMODIFIED s_client <-> UNMODIFIED s_server, both with hybrid creds", "legacy",
           "accept-classical-only", o, r, "legacy-to-legacy mutual TLS with hybrid credentials")
    lc = subprocess.run(
        [a.legacy_openssl, "verify", "-CAfile", os.path.join(d, "ca.pem"), os.path.join(d, "server.pem"),
         os.path.join(d, "client.pem")], capture_output=True, text=True,
        env={k: v for k, v in os.environ.items() if k != "OPENSSL_CONF"})
    record("T06b", "UNMODIFIED openssl verify of hybrid chain (server+client)", "legacy",
           "accept-classical-only", "accept-classical-only" if lc.returncode == 0 else "reject",
           lc.stdout.strip().replace("\n", " ")[:150], "legacy X.509 processing of hybrid certificate")

    hs = Server([PY, HSB, "server", "--cert", os.path.join(d, "server.pem"), "--key", os.path.join(d, "server.key"),
                 "--ca", os.path.join(d, "ca.pem")], env(pol_h), os.path.join(work, "legacy_py.log"))
    record("T07", "hybrid client (both, permissive) -> legacy server (no PQ proof)", "client",
           "accept-classical-only", *hybrid_client(d, hs.port, "both", "permissive", env(pol_h)),
           "permissive link falls back, logged as classical-only")
    record("T08", "hybrid client (both, STRICT) -> legacy server (no PQ proof)", "client",
           "reject", *hybrid_client(d, hs.port, "both", "strict", env(pol_h)), "strict client refuses fallback")
    hs.stop()

    # ---- forged server certificates (quantum adversary with the CA's classical key)
    for tid, name, legacy_expect in (("T09", "F1_classical_sig_corrupt", "reject"),
                                     ("T10", "F2_pq_sig_corrupt_classical_forged", "accept-classical-only"),
                                     ("T11", "F3_pq_key_substituted", "accept-classical-only"),
                                     ("T12", "F4_alt_alg_mismatch", "accept-classical-only")):
        cp, kp, pp = fs[name]
        s = hserver("both", "permissive", pol_m, cp, kp, pp)
        o, r = legacy_client(a.legacy_openssl, d, s.port)
        record(tid + "a", "server cert %s -> UNMODIFIED legacy client" % name, "legacy", legacy_expect, o, r,
               "shows what classical-only verification accepts")
        o, r = hybrid_client(d, s.port, "both", "strict", env(pol_h))
        record(tid + "b", "server cert %s -> hybrid client (both)" % name, "client", "reject", o, r,
               "conjunctive certificate validation")
        o, r = hybrid_client(d, s.port, "pq", "strict", env(pol_h))
        pq_expect = "accept-hybrid" if name == "F1_classical_sig_corrupt" else "reject"
        record(tid + "c", "server cert %s -> hybrid client (pq-only)" % name, "client", pq_expect, o, r,
               "PQ-only mode relies on the PQ signature alone" if pq_expect != "reject"
               else "PQ-only certificate validation")
        s.stop()

    # ---- forged client certificates against the server
    for tid, name in (("T13", "F2_pq_sig_corrupt_classical_forged"), ("T14", "F3_pq_key_substituted")):
        cp, kp, pp = fc[name]
        s = hserver("both", "strict", pol_h)
        o, r = hybrid_client(d, s.port, "both", "strict", env(pol_h), ["--cert", cp, "--key", kp, "--pqkey", pp])
        record(tid, "client cert %s -> strict hybrid server" % name, "server", "reject", o, r or s.last_reason(),
               "server-side conjunctive validation")
        s.stop()

    # ---- foreign CA
    s = hserver("both", "strict", pol_h, dd=foreign)
    record("T15", "server from an unrelated hybrid CA -> hybrid client", "client", "reject",
           *hybrid_client(d, s.port, "both", "strict", env(pol_h)), "chain validation")
    s.stop()

    # ---- proof of possession: replay, reflection, stripping
    rec_s = os.path.join(work, "server_proof.bin")
    rec_c = os.path.join(work, "client_proof.bin")
    s = hserver("both", "strict", pol_h, extra=["--adv-record", rec_s])
    hybrid_client(d, s.port, "both", "strict", env(pol_h), ["--adv-record", rec_c])
    s.stop()
    s = hserver("both", "strict", pol_h, extra=["--adv-replay", rec_s])
    record("T16", "server replays a PQ proof recorded in an earlier session", "client", "reject",
           *hybrid_client(d, s.port, "both", "strict", env(pol_h)), "proof bound to TLS session (no replay)")
    s.stop()
    s = hserver("both", "strict", pol_h, extra=["--adv-replay", rec_c])
    record("T17", "server reflects the client's own PQ proof", "client", "reject",
           *hybrid_client(d, s.port, "both", "strict", env(pol_h)), "role separation (no reflection)")
    s.stop()
    s = hserver("both", "strict", pol_h)
    o, r = hybrid_client(d, s.port, "both", "strict", env(pol_h), ["--adv-replay", rec_c])
    record("T18", "client replays a PQ proof recorded in an earlier session", "server", "reject",
           o, r or s.last_reason(), "proof bound to TLS session (no replay)")
    s.stop()
    s = hserver("both", "strict", pol_h, extra=["--adv-no-proof"])
    record("T19", "server proof stripped -> STRICT client", "client", "reject",
           *hybrid_client(d, s.port, "both", "strict", env(pol_h)), "downgrade resistance")
    record("T20", "server proof stripped after negotiating pqha/1 -> permissive client", "client", "reject",
           *hybrid_client(d, s.port, "both", "permissive", env(pol_h)),
           "fallback only for peers that never negotiated hybrid (no silent strip)")
    s.stop()

    # ---- key-exchange downgrade
    s = hserver("both", "strict", pol_h)
    record("T21", "client offers only classical X25519 -> hybrid-KEX-only server", "server", "reject",
           *hybrid_client(d, s.port, "both", "strict", env(pol_c)), "no key-exchange downgrade")
    s.stop()

    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    npass = sum(r["result"] == "PASS" for r in rows)
    print("\n%d/%d tests passed; legacy peer = %s; results in %s" % (npass, len(rows), legacy_ver, a.out))
    shutil.rmtree(work, ignore_errors=True)
    return 0 if npass == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
