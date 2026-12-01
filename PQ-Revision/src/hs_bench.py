#!/usr/bin/env python3
"""
hs_bench.py - mutual-TLS 1.3 handshake benchmark with one CSV row per run.

It measures the TLS part only (no TUN device, no root), so you can separate
"TLS handshake" from "tunnel setup + 5G registration" in the paper's tables.

Server:
  OPENSSL_CONF=$PWD/strict.cnf python hs_bench.py server --port 4433 \
      --cert certs/mldsa44/server.pem --key certs/mldsa44/server.key \
      --ca certs/mldsa44/ca.pem --log server_mldsa44.csv

Client (100 measured runs after 5 warm-up runs):
  OPENSSL_CONF=$PWD/strict.cnf python hs_bench.py client --host 10.42.0.234 --port 4433 \
      --server-name tunnel-server --ca certs/mldsa44/ca.pem \
      --cert certs/mldsa44/client.pem --key certs/mldsa44/client.key \
      --runs 100 --label mldsa44_X25519MLKEM768 --log client_mldsa44.csv

Client columns: tcp_ms (TCP connect), hs_ms (ClientHello sent -> handshake complete
at the client), confirm_ms (-> server has verified the client certificate and
answered), bytes_out / bytes_in (TLS bytes on the wire during the handshake).
"""
import argparse
import csv
import math
import os
import socket
import ssl
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pq_tls  # noqa: E402


def now():
    return time.perf_counter()


def append_row(path, fields, row):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new:
            w.writeheader()
        w.writerow(row)


# ------------------------------------------------------------------ server
S_FIELDS = ["time", "peer", "ok", "hs_ms", "tls", "cipher", "group", "client_subject", "error", "groups", "sigalgs"]


def run_server(a):
    ctx = pq_tls.server_context(a.cert, a.key, a.ca, require_client_cert=not a.no_client_cert)
    pol = pq_tls.active_policy()
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind((a.bind, a.port))
    lsock.listen(64)
    print("listening on %s:%d  policy=%s" % (a.bind, a.port, pol), flush=True)
    while True:
        conn, addr = lsock.accept()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.settimeout(a.timeout)
        row = {"time": "%.3f" % time.time(), "peer": addr[0], "ok": 0, "hs_ms": "", "tls": "", "cipher": "", "group": "",
               "client_subject": "", "error": "", "groups": pol["groups"], "sigalgs": pol["sigalgs"]}
        t0 = now()
        try:
            tls = ctx.wrap_socket(conn, server_side=True)   # full handshake incl. client-cert check
            row["hs_ms"] = "%.3f" % ((now() - t0) * 1000)
            row["group"] = pq_tls.enforce_group(tls)          # fail closed on a policy mismatch
            peer = tls.getpeercert()
            if peer:
                row["client_subject"] = "/".join("%s=%s" % kv for rdn in peer.get("subject", ()) for kv in rdn)
            row.update(ok=1, tls=tls.version(), cipher=tls.cipher()[0])
            tls.sendall(b"K")
            try:
                tls.recv(1)
            except (OSError, ssl.SSLError):
                pass
            tls.close()
        except (ssl.SSLError, OSError) as e:
            row["error"] = "%s: %s" % (type(e).__name__, str(e)[:120])
            conn.close()
        if a.log:
            append_row(a.log, S_FIELDS, row)
        if not row["ok"]:
            print("REJECTED %s  %s" % (addr[0], row["error"]), flush=True)


# ------------------------------------------------------------------ client
C_FIELDS = ["label", "run", "ok", "tcp_ms", "hs_ms", "confirm_ms", "bytes_out", "bytes_in",
            "tls", "cipher", "group", "error", "groups", "sigalgs", "openssl"]


def one_handshake(ctx, a):
    """Handshake through memory BIOs so the TLS bytes in each direction can be counted."""
    res = {"ok": 0, "tcp_ms": "", "hs_ms": "", "confirm_ms": "", "bytes_out": 0, "bytes_in": 0,
           "tls": "", "cipher": "", "group": "", "error": ""}
    sock = None
    try:
        t0 = now()
        sock = socket.create_connection((a.host, a.port), timeout=a.timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        t1 = now()
        res["tcp_ms"] = "%.3f" % ((t1 - t0) * 1000)
        inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(inc, out, server_hostname=a.server_name)

        def flush():
            data = out.read()
            if data:
                sock.sendall(data)
                res["bytes_out"] += len(data)

        def pull():
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError("peer closed the connection")
            inc.write(chunk)
            return len(chunk)

        while True:
            try:
                obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                flush()
                res["bytes_in"] += pull()
        flush()                                   # client Certificate / CertificateVerify / Finished
        t2 = now()
        res["hs_ms"] = "%.3f" % ((t2 - t1) * 1000)
        res.update(tls=obj.version(), cipher=obj.cipher()[0])
        res["group"] = pq_tls.enforce_group(obj)              # fail closed on a policy mismatch
        while True:                               # wait for the server's verdict on our certificate
            try:
                if obj.read(1) == b"K":
                    break
                raise ConnectionError("server closed without confirming")
            except ssl.SSLWantReadError:
                pull()
        res["confirm_ms"] = "%.3f" % ((now() - t1) * 1000)
        res["ok"] = 1
        try:
            obj.write(b"Q")
            flush()
        except ssl.SSLError:
            pass
    except (ssl.SSLError, OSError) as e:
        res["error"] = "%s: %s" % (type(e).__name__, str(e)[:120])
    finally:
        if sock:
            sock.close()
    return res


def summarize(vals):
    n = len(vals)
    if n == 0:
        return "no successful runs"
    m = statistics.mean(vals)
    sd = statistics.stdev(vals) if n > 1 else 0.0
    half = 1.96 * sd / math.sqrt(n) if n > 1 else 0.0     # normal approximation, fine for n >= 30
    return "n=%d mean=%.2f median=%.2f sd=%.2f 95%%CI=[%.2f, %.2f] min=%.2f max=%.2f" % (
        n, m, statistics.median(vals), sd, m - half, m + half, min(vals), max(vals))


def run_client(a):
    ctx = pq_tls.client_context(a.ca, a.cert, a.key, check_hostname=not a.no_hostname_check)
    pol = pq_tls.active_policy()
    for _ in range(a.warmup):
        one_handshake(ctx, a)
        time.sleep(a.gap)
    rows = []
    for i in range(1, a.runs + 1):
        r = one_handshake(ctx, a)
        r.update(label=a.label, run=i, groups=pol["groups"], sigalgs=pol["sigalgs"], openssl=pol["openssl"])
        rows.append(r)
        if a.log:
            append_row(a.log, C_FIELDS, r)
        time.sleep(a.gap)
    ok = [r for r in rows if r["ok"]]
    print("label=%s  policy groups=%r sigalgs=%r" % (a.label, pol["groups"], pol["sigalgs"]))
    print("success %d/%d" % (len(ok), len(rows)))
    if ok:
        print("tls=%s cipher=%s group=%s bytes_out=%s bytes_in=%s" % (ok[0]["tls"], ok[0]["cipher"],
              sorted({r["group"] for r in ok}),
              sorted({r["bytes_out"] for r in ok}), sorted({r["bytes_in"] for r in ok})))
        print("hs_ms      ", summarize([float(r["hs_ms"]) for r in ok]))
        print("confirm_ms ", summarize([float(r["confirm_ms"]) for r in ok]))
    for e in sorted({r["error"] for r in rows if r["error"]}):
        print("error:", e)
    return 0 if len(ok) == len(rows) else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="mode", required=True)
    s = sub.add_parser("server")
    s.add_argument("--bind", default="0.0.0.0")
    s.add_argument("--port", type=int, default=4433)
    s.add_argument("--cert", required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--ca", required=True)
    s.add_argument("--no-client-cert", action="store_true", help="server-only auth (old behaviour)")
    s.add_argument("--timeout", type=float, default=15)
    s.add_argument("--log")
    c = sub.add_parser("client")
    c.add_argument("--host", required=True)
    c.add_argument("--port", type=int, default=4433)
    c.add_argument("--server-name", default="tunnel-server")
    c.add_argument("--ca", required=True)
    c.add_argument("--cert")
    c.add_argument("--key")
    c.add_argument("--no-hostname-check", action="store_true")
    c.add_argument("--runs", type=int, default=100)
    c.add_argument("--warmup", type=int, default=5)
    c.add_argument("--gap", type=float, default=0.05, help="seconds between runs")
    c.add_argument("--timeout", type=float, default=15)
    c.add_argument("--label", default="")
    c.add_argument("--log")
    a = ap.parse_args()
    return run_server(a) if a.mode == "server" else run_client(a)


if __name__ == "__main__":
    sys.exit(main())
