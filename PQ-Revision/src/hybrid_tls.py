#!/usr/bin/env python3
"""
hybrid_tls.py - TLS 1.3 with hybrid certificates and a post-quantum proof of key
possession bound to the TLS session.

Two authentication operations are kept separate:
  (1) certificate validation  : classical X.509 signature (done by the TLS library)
                                + PQ signature over the preTBSCertificate (hybrid_cert.py)
  (2) proof of key possession : classical CertificateVerify inside the TLS handshake
                                + PQ signature over a channel binding of THIS TLS session,
                                  sent as the first application message ("PQHA" frame)

Signed message for the PQ proof:
  "5G-PQ hybrid-auth v1" 0x00 role 0x00 channel_binding
where channel_binding is the TLS 1.3 Finished-based binding of the connection
(Python ssl: get_channel_binding("tls-unique"); session resumption is disabled,
so it is unique per full handshake). A proof cannot be replayed into another
session, and role separation stops reflection of the client's proof.

Negotiation: a hybrid-capable endpoint offers the ALPN identifier "pqha/1".
ALPN travels in ClientHello / EncryptedExtensions, so it is covered by the TLS 1.3
transcript (stripping it breaks the handshake unless the classical authentication
is also forged - which the strict policy then catches, because no PQ proof follows).
A peer that does not negotiate "pqha/1" is a legacy peer.

Verification modes (paper Sec. 5.3):
  classical : legacy behaviour, no PQ checks, no proof sent
  pq        : (client side) TLS-level verification off; PQ chain + hostname + PQ proof only
  both      : TLS classical verification + PQ chain + PQ proof   (conjunctive)
Policy (minimum acceptable mode):
  strict     : a peer that offers no PQ proof is rejected
  permissive : such a peer is accepted as "classical-only" and logged as such

Bench / test use:
  server: python hybrid_tls.py server --dir certs/hybrid/ecdsa-p256+mldsa65 --mode both --policy strict --port 4440
  client: python hybrid_tls.py client --dir certs/hybrid/ecdsa-p256+mldsa65 --mode both --policy strict \
              --host 127.0.0.1 --port 4440 --runs 100 --label ecdsa+mldsa65_both --log hybrid_client.csv
Key exchange group: start the process with OPENSSL_CONF=<policy file from pq_tls.py>.
"""
import argparse
import csv
import math
import os
import socket
import ssl
import statistics
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hybrid_cert as hc  # noqa: E402
import pq_tls  # noqa: E402
import pyoqs  # noqa: E402
from cryptography import x509  # noqa: E402

MAGIC = b"PQHA"
ALPN = "pqha/1"
LABEL = b"5G-PQ hybrid-auth v1"


def now():
    return time.perf_counter()


# ------------------------------------------------------------------ proof frames
def proof_message(role, binding):
    return LABEL + b"\x00" + role + b"\x00" + binding


def make_frame(role, alg, signer, binding, attestation=b""):
    """signer: bytes private key, or a callable msg -> signature (TPM-protected keys)."""
    msg = proof_message(role, binding)
    sig = signer(msg) if callable(signer) else pyoqs.Sig(alg).sign(msg, signer)
    a = alg.encode()
    return (MAGIC + b"\x02" + role + bytes([len(a)]) + a + struct.pack(">I", len(sig)) + sig
            + struct.pack(">I", len(attestation)) + attestation)


def parse_frame(buf):
    """-> (role, alg, sig, frame_len, attestation) or None if more bytes are needed."""
    if len(buf) < 7:
        return None
    if buf[:4] != MAGIC or buf[4] not in (1, 2):
        raise hc.HybridError("not a hybrid-auth frame")
    role = buf[5:6]
    n = buf[6]
    if len(buf) < 7 + n + 4:
        return None
    alg = buf[7:7 + n].decode()
    (slen,) = struct.unpack(">I", buf[7 + n:11 + n])
    if slen > 65536:
        raise hc.HybridError("oversized proof")
    end = 11 + n + slen
    if len(buf) < end:
        return None
    att = b""
    if buf[4] == 2:
        if len(buf) < end + 4:
            return None
        (alen,) = struct.unpack(">I", buf[end:end + 4])
        if alen > 65536:
            raise hc.HybridError("oversized attestation")
        if len(buf) < end + 4 + alen:
            return None
        att = buf[end + 4:end + 4 + alen]
        end += 4 + alen
    return role, alg, buf[11 + n:11 + n + slen], end, att


def check_peer(peer_der, ca, ca_name_check, mode, hostname=None):
    """PQ checks of the peer certificate. Returns (alg, pq_pk)."""
    cert = x509.load_der_x509_certificate(peer_der)
    if mode == "pq":                       # TLS layer did not verify: do validity + name ourselves
        hc.verify(cert, ca, "pq")
        if hostname:
            try:
                san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                names = san.get_values_for_type(x509.DNSName)
            except x509.ExtensionNotFound:
                names = []
            if hostname not in names:
                raise hc.HybridError("hostname %s not in certificate" % hostname)
    else:
        hc.verify_pq(cert, ca)
    if ca_name_check:
        hc.verify_pq(ca, ca)               # trust anchor's own PQ self-signature
    pk = hc.pq_public_key(cert)
    if pk is None:
        raise hc.HybridError("peer certificate has no PQ public key")
    return pk


def verify_proof(frame, expect_role, pk, binding):
    role, alg, sig = frame[0], frame[1], frame[2]
    if role != expect_role:
        raise hc.HybridError("proof has role %r, expected %r (reflection?)" % (role, expect_role))
    if alg != pk[0]:
        raise hc.HybridError("proof algorithm %s does not match certificate PQ key %s" % (alg, pk[0]))
    if not pyoqs.Sig(alg).verify(proof_message(role, binding), sig, pk[1]):
        raise hc.HybridError("PQ proof of possession invalid (wrong key or other session)")


class Endpoint:
    def __init__(self, d, role, cert=None, key=None, pqkey=None, ca=None):
        self.dir = d
        j = (lambda f: os.path.join(d, f)) if d else (lambda f: None)
        self.cert = cert or j(role + ".pem")
        self.key = key or j(role + ".key")
        self.pqkey = pqkey or j(role + ".pqkey")
        self.ca_path = ca or j("ca.pem")
        self.ca = hc.load_cert(self.ca_path)
        self.tpm_doc = None
        self.last = {}                                   # per-step timings of the last signature / attestation
        self.alg = self.pq_pk = self.pq_sk = None
        if self.pqkey and os.path.exists(self.pqkey):
            import json as _json
            doc = _json.load(open(self.pqkey))
            if str(doc.get("format", "")).startswith("pqkey-tpm"):
                import base64 as _b64
                self.tpm_doc = doc                       # private key stays sealed until each signature
                self.alg, self.pq_pk = doc["alg"], _b64.b64decode(doc["pk"])
            else:
                self.alg, self.pq_pk, self.pq_sk = hc.load_pq(self.pqkey)

    def signer(self):
        if self.tpm_doc is None:
            return self.pq_sk
        import tpm_keystore

        def _sign(msg):
            return tpm_keystore.sign(self.tpm_doc, msg, self.last)
        return _sign

    def attestation(self, binding):
        if self.tpm_doc is None or "ak" not in self.tpm_doc:
            raise hc.HybridError("attestation requested but %s has no TPM attestation key" % self.pqkey)
        import tpm_keystore
        return tpm_keystore.attest(self.tpm_doc, binding, self.last)


def append_row(path, fields, row):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new:
            w.writeheader()
        w.writerow(row)


def _read_frame(recv, buf=b""):
    fr = parse_frame(buf) if buf else None
    while fr is None:
        chunk = recv()
        if not chunk:
            raise ConnectionError("peer closed during hybrid authentication")
        buf += chunk
        fr = parse_frame(buf)
    return fr, buf[fr[3]:]


def load_registry(path):
    import json as _json
    # no registry file yet = no enrolled attestation keys (attestation-required links then reject)
    return _json.load(open(path)) if path and os.path.exists(path) else {}


def server_hybrid(tls, ep, mode, policy, send, recv, adv=None, attest="off", registry=None):
    """Server side of the hybrid authentication, right after the TLS handshake.
    attest: "off" | "required" (client must send a TPM attestation bound to this session).
    Returns (outcome, leftover_bytes). Raises HybridError / ConnectionError to reject."""
    adv = adv or {}
    if mode == "classical":
        return "classical-only", b""
    if tls.selected_alpn_protocol() != ALPN:
        if policy == "strict":
            raise hc.HybridError("peer did not negotiate %s (legacy peer) - strict policy" % ALPN)
        return "classical-only", b""
    binding = tls.get_channel_binding("tls-unique")
    fr, rest = _read_frame(recv)
    pk = check_peer(tls.getpeercert(binary_form=True), ep.ca, False, "both")
    verify_proof(fr, b"C", pk, binding)
    if attest == "required":
        import hashlib as _hl
        import tpm_keystore
        if not fr[4]:
            raise hc.HybridError("client sent no TPM attestation (required on this link)")
        entry = (registry or {}).get(_hl.sha256(pk[1]).hexdigest())
        if entry is None:
            raise hc.HybridError("no enrolled attestation key for this client's PQ key")
        try:
            tpm_keystore.verify_attestation(fr[4], binding, pk[1], entry["ak_pem"],
                                            bytes.fromhex(entry["policy"]) if entry.get("policy") else b"")
        except tpm_keystore.AttestationError as e:
            raise hc.HybridError("attestation rejected: %s" % e)
    if adv.get("replay") is not None:
        out = adv["replay"]                                   # adversary: replayed proof
    elif adv.get("no_proof"):
        out = b""
    else:
        out = make_frame(b"S", ep.alg, ep.signer(), binding)
    if adv.get("record"):
        open(adv["record"], "wb").write(out)
    if out:
        send(out)
    return ("hybrid+attested" if attest == "required" else "hybrid"), rest


def client_hybrid(obj, ep, mode, policy, server_name, send, recv, adv=None, attest=False):
    """Client side. attest: include a TPM attestation bound to this session.
    Returns (outcome, leftover_bytes, proof_out_len, proof_in_len)."""
    adv = adv or {}
    if mode == "classical":
        return "classical-only", b"", 0, 0
    if obj.selected_alpn_protocol() != ALPN:
        if policy == "strict":
            raise hc.HybridError("server did not negotiate %s (legacy server) - strict policy" % ALPN)
        return "classical-only", b"", 0, 0
    binding = obj.get_channel_binding("tls-unique")
    if adv.get("replay") is not None:
        frame = adv["replay"]
    else:
        att = adv["attestation"] if adv.get("attestation") is not None else (
            ep.attestation(binding) if attest else b"")
        if adv.get("record_attestation"):
            open(adv["record_attestation"], "wb").write(att)
        frame = make_frame(b"C", ep.alg, ep.signer(), binding, att)
    if adv.get("record"):
        open(adv["record"], "wb").write(frame)
    send(frame)
    first = recv()
    if not first:
        raise ConnectionError("server closed during hybrid authentication")
    if first[:4] != MAGIC[:len(first[:4])]:
        raise hc.HybridError("server negotiated %s but sent no PQ proof (first bytes %s)"
                             % (ALPN, first[:8].hex()))
    fr, rest = _read_frame(recv, first)
    pk = check_peer(obj.getpeercert(binary_form=True), ep.ca, False, mode, server_name)
    verify_proof(fr, b"S", pk, binding)
    return "hybrid", rest, len(frame), fr[3]


# ------------------------------------------------------------------ server
S_FIELDS = ["time", "label", "outcome", "reason", "tls_ms", "pq_ms", "total_ms", "mode", "policy", "group", "groups"]


def recv_some(tls, buf, deadline):
    tls.settimeout(max(0.05, deadline - time.time()))
    chunk = tls.recv(65536)
    if not chunk:
        raise ConnectionError("peer closed")
    return buf + chunk


def run_server(a):
    ep = Endpoint(a.dir, "server", a.cert, a.key, a.pqkey, a.ca)
    ctx = pq_tls.server_context(ep.cert, ep.key, ep.ca_path, require_client_cert=True)
    if a.mode != "classical":
        ctx.set_alpn_protocols([ALPN])
    pol = pq_tls.active_policy()
    replay = open(a.adv_replay, "rb").read() if a.adv_replay else None
    registry = load_registry(a.ak_registry)
    lsock = socket.socket()
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind((a.bind, a.port))
    lsock.listen(64)
    print("hybrid server on %s:%d mode=%s policy=%s groups=%s" % (a.bind, a.port, a.mode, a.policy, pol["groups"]),
          flush=True)
    while True:
        conn, addr = lsock.accept()
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        row = {"time": "%.3f" % time.time(), "label": a.label, "outcome": "rejected", "reason": "",
               "tls_ms": "", "pq_ms": "", "total_ms": "", "mode": a.mode, "policy": a.policy, "group": "",
               "groups": pol["groups"]}
        t0 = now()
        tls = None
        try:
            conn.settimeout(a.timeout)
            tls = ctx.wrap_socket(conn, server_side=True)
            t1 = now()
            row["tls_ms"] = "%.3f" % ((t1 - t0) * 1000)
            row["group"] = pq_tls.enforce_group(tls)
            tls.settimeout(a.timeout)
            adv = {"replay": replay, "no_proof": a.adv_no_proof, "record": a.adv_record}
            outcome, _ = server_hybrid(tls, ep, a.mode, a.policy, tls.sendall, lambda: tls.recv(65536), adv,
                                       a.attest, registry)
            if outcome == "classical-only":
                tls.recv(65536)        # bench protocol: a legacy peer speaks first (as the tunnel client does)
            tls.sendall(b"K")
            row["outcome"] = outcome
            row["pq_ms"] = "%.3f" % ((now() - t1) * 1000)
            row["total_ms"] = "%.3f" % ((now() - t0) * 1000)
            try:
                tls.settimeout(2)
                tls.recv(1)
            except (OSError, ssl.SSLError):
                pass
        except (hc.HybridError, ssl.SSLError, OSError, ValueError) as e:
            row["reason"] = "%s: %s" % (type(e).__name__, str(e)[:150])
            print("REJECTED", row["reason"], flush=True)
        finally:
            try:
                (tls or conn).close()
            except OSError:
                pass
        if a.log:
            append_row(a.log, S_FIELDS, row)


# ------------------------------------------------------------------ client
TPM_FIELDS = ["parent_ms", "load_ms", "session_ms", "unseal_ms", "flush_ms", "decrypt_ms", "sign_ms", "wipe_ms",
              "attest_ms"]
C_FIELDS = ["label", "run", "ok", "outcome", "reason", "tcp_ms", "tls_ms", "pq_ms", "total_ms",
            "bytes_out", "bytes_in", "proof_out", "proof_in", "group", "mode", "policy", "groups", "openssl"] + TPM_FIELDS


class BioConn:
    """TLS over memory BIOs so every byte on the wire is counted."""

    def __init__(self, sock, ctx, server_name):
        self.sock = sock
        self.inc, self.out = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.obj = ctx.wrap_bio(self.inc, self.out, server_hostname=server_name)
        self.bytes_out = self.bytes_in = 0

    def _flush(self):
        d = self.out.read()
        if d:
            self.sock.sendall(d)
            self.bytes_out += len(d)

    def _pull(self):
        c = self.sock.recv(65536)
        if not c:
            raise ConnectionError("peer closed the connection")
        self.inc.write(c)
        self.bytes_in += len(c)

    def handshake(self):
        while True:
            try:
                self.obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                self._flush()
                self._pull()
        self._flush()

    def send(self, data):
        self.obj.write(data)
        self._flush()

    def recv(self):
        while True:
            try:
                return self.obj.read(65536)
            except ssl.SSLWantReadError:
                self._flush()
                self._pull()


def client_ctx(ep, mode):
    if mode == "pq":
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE        # classical chain deliberately NOT relied on
        ctx.load_cert_chain(ep.cert, ep.key)
        pq_tls.no_auto_chain(ctx)
        if mode != "classical":
            ctx.set_alpn_protocols([ALPN])
        return ctx
    ctx = pq_tls.client_context(ep.ca_path, ep.cert, ep.key)
    if mode != "classical":
        ctx.set_alpn_protocols([ALPN])
    return ctx


def one_run(a, ep, ctx, replay):
    r = {"ok": 0, "outcome": "rejected", "reason": "", "tcp_ms": "", "tls_ms": "", "pq_ms": "", "total_ms": "",
         "bytes_out": "", "bytes_in": "", "proof_out": 0, "proof_in": 0, "group": ""}
    r.update({k: "" for k in TPM_FIELDS})
    sock = None
    try:
        t0 = now()
        sock = socket.create_connection((a.host, a.port), timeout=a.timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        t1 = now()
        c = BioConn(sock, ctx, a.server_name)
        c.handshake()
        t2 = now()
        r["group"] = pq_tls.enforce_group(c.obj)
        adv = {"replay": replay, "record": a.adv_record, "record_attestation": a.adv_record_attestation,
               "attestation": open(a.adv_attestation, "rb").read() if a.adv_attestation else None}
        ep.last = {}
        outcome, rest, pout, pin = client_hybrid(c.obj, ep, a.mode, a.policy, a.server_name, c.send, c.recv, adv,
                                                 a.attest)
        r.update({k: "%.3f" % v for k, v in ep.last.items()})
        if outcome == "classical-only" and a.mode == "classical":
            c.send(b"LEGACY\n")
        while not rest:
            rest = c.recv()
        if rest[:1] != b"K":
            raise hc.HybridError("missing confirmation")
        r.update(outcome=outcome, proof_out=pout, proof_in=pin)
        t3 = now()
        r.update(ok=1, tcp_ms="%.3f" % ((t1 - t0) * 1000), tls_ms="%.3f" % ((t2 - t1) * 1000),
                 pq_ms="%.3f" % ((t3 - t2) * 1000), total_ms="%.3f" % ((t3 - t0) * 1000),
                 bytes_out=c.bytes_out, bytes_in=c.bytes_in)
        try:
            c.send(b"Q")
        except (ssl.SSLError, OSError):
            pass
    except (hc.HybridError, ssl.SSLError, OSError, ValueError) as e:
        r["reason"] = "%s: %s" % (type(e).__name__, str(e)[:150])
    finally:
        if sock:
            sock.close()
    return r


def summarize(v):
    if not v:
        return "no successful runs"
    m = statistics.mean(v)
    sd = statistics.stdev(v) if len(v) > 1 else 0.0
    h = 1.96 * sd / math.sqrt(len(v)) if len(v) > 1 else 0.0
    return "n=%d mean=%.2f median=%.2f sd=%.2f 95%%CI=[%.2f, %.2f]" % (len(v), m, statistics.median(v), sd, m - h, m + h)


def run_client(a):
    ep = Endpoint(a.dir, "client", a.cert, a.key, a.pqkey, a.ca)
    ctx = client_ctx(ep, a.mode)
    pol = pq_tls.active_policy()
    replay = open(a.adv_replay, "rb").read() if a.adv_replay else None
    for _ in range(a.warmup):
        one_run(a, ep, ctx, replay)
    rows = []
    for i in range(1, a.runs + 1):
        r = one_run(a, ep, ctx, replay)
        r.update(label=a.label, run=i, mode=a.mode, policy=a.policy, groups=pol["groups"], openssl=pol["openssl"])
        rows.append(r)
        if a.log:
            append_row(a.log, C_FIELDS, r)
        time.sleep(a.gap)
    ok = [r for r in rows if r["ok"]]
    print("label=%s mode=%s policy=%s groups=%r" % (a.label, a.mode, a.policy, pol["groups"]))
    print("success %d/%d  outcomes=%s  group=%s" % (len(ok), len(rows), sorted({r["outcome"] for r in rows}),
                                                     sorted({r["group"] for r in ok})))
    if ok:
        print("bytes_out=%s bytes_in=%s proof_out=%s proof_in=%s" % (
            sorted({r["bytes_out"] for r in ok})[:3], sorted({r["bytes_in"] for r in ok})[:3],
            sorted({r["proof_out"] for r in ok})[:3], sorted({r["proof_in"] for r in ok})[:3]))
        for col in ["tls_ms", "pq_ms", "total_ms"] + TPM_FIELDS:
            v = [float(r[col]) for r in ok if r.get(col)]
            if v:
                print("%-10s %s" % (col, summarize(v)))
    for e in sorted({r["reason"] for r in rows if r["reason"]}):
        print("reason:", e)
    return 0 if len(ok) == len(rows) else 1


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="role", required=True)
    for name in ("server", "client"):
        p = sub.add_parser(name)
        p.add_argument("--dir", required=True, help="hybrid credential folder from hybrid_cert.py make")
        p.add_argument("--mode", choices=("classical", "pq", "both"), default="both")
        p.add_argument("--policy", choices=("strict", "permissive"), default="strict")
        p.add_argument("--port", type=int, default=4440)
        p.add_argument("--cert"), p.add_argument("--key"), p.add_argument("--pqkey"), p.add_argument("--ca")
        p.add_argument("--timeout", type=float, default=15)
        p.add_argument("--label", default="")
        p.add_argument("--log")
        p.add_argument("--adv-replay", help="ADVERSARY: send this recorded proof instead of signing")
        p.add_argument("--adv-record", help="record the proof frame sent (for replay tests)")
    s = sub.choices["server"]
    s.add_argument("--bind", default="0.0.0.0")
    s.add_argument("--attest", choices=("off", "required"), default="off")
    s.add_argument("--ak-registry", help="JSON from tpm_keystore.py enroll")
    s.add_argument("--adv-no-proof", action="store_true", help="ADVERSARY: strip the server proof")
    c = sub.choices["client"]
    c.add_argument("--host", required=True)
    c.add_argument("--attest", action="store_true", help="send a TPM attestation (TPM-protected .pqkey with AK)")
    c.add_argument("--adv-attestation", help="ADVERSARY: send this recorded attestation instead")
    c.add_argument("--adv-record-attestation", help="record the attestation sent (for replay tests)")
    c.add_argument("--server-name", default="strangebit.com")
    c.add_argument("--runs", type=int, default=100)
    c.add_argument("--warmup", type=int, default=5)
    c.add_argument("--gap", type=float, default=0.05)
    a = ap.parse_args()
    if a.role == "server" and a.mode == "pq":
        print("note: server-side 'pq' mode = 'both' (Python's TLS server always validates the classical "
              "chain of a requested client certificate)", flush=True)
    return run_server(a) if a.role == "server" else run_client(a)


if __name__ == "__main__":
    sys.exit(main())
