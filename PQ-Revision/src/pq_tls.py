#!/usr/bin/env python3
"""
pq_tls.py - TLS 1.3 contexts with MUTUAL certificate authentication, plus the
per-endpoint policy file that pins key-exchange groups and signature algorithms.

Python's ssl module cannot set groups or signature algorithms itself, so the
policy is an OpenSSL config file that the process must be STARTED with:

    python pq_tls.py policy --out strict.cnf --groups X25519MLKEM768 \
                            --sigalgs mldsa44:mldsa65
    OPENSSL_CONF=$PWD/strict.cnf python server_pq.py

The policy file is the endpoint's "minimum acceptable mode": an endpoint whose
file lists only PQ/hybrid groups and PQ signature algorithms cannot be talked
down to classical ones, because it never offers or accepts them.
"""
import argparse
import os
import ssl
import sys


import ctypes


def _libssl():
    cands = [None, os.path.join(sys.prefix, "lib", "libssl.so.3"), "libssl.so.3"]
    for c in cands:
        try:
            lib = ctypes.CDLL(c)
            lib.SSL_CTX_ctrl  # noqa: B018  (symbol present?)
            return lib
        except (OSError, AttributeError):
            continue
    return None


def no_auto_chain(ctx):
    """Stop OpenSSL from appending the CA certificate(s) from the trust store to our
    Certificate message (SSL_MODE_NO_AUTO_CHAIN). The peer holds the trust anchor
    already, so only the end-entity certificate is sent, as in a real deployment.
    Set PQ_SEND_CA=1 to keep OpenSSL's default behaviour. Returns True if applied."""
    if os.environ.get("PQ_SEND_CA"):
        return False
    lib = _libssl()
    if lib is None:
        return False
    lib.SSL_CTX_ctrl.restype = ctypes.c_long
    lib.SSL_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
    lib.SSL_CTX_get_options.restype = ctypes.c_uint64
    lib.SSL_CTX_get_options.argtypes = [ctypes.c_void_p]
    # CPython: PySSLContext = { PyObject_HEAD; SSL_CTX *ctx; ... }
    p = ctypes.c_void_p.from_address(id(ctx) + 2 * ctypes.sizeof(ctypes.c_void_p)).value
    if not p or lib.SSL_CTX_get_options(p) != ctx.options:   # safety check: is it really our SSL_CTX?
        return False
    SSL_CTRL_MODE, SSL_MODE_NO_AUTO_CHAIN = 33, 0x8
    return bool(lib.SSL_CTX_ctrl(p, SSL_CTRL_MODE, SSL_MODE_NO_AUTO_CHAIN, None) & SSL_MODE_NO_AUTO_CHAIN)


class PolicyError(ssl.SSLError):
    pass


def _ssl_ptr(o):
    """SSL* behind an ssl.SSLSocket / ssl.SSLObject (CPython: PySSLSocket = {HEAD; Socket; SSL *ssl})."""
    lib = _libssl()
    inner = getattr(o, "_sslobj", None) or o
    if lib is None or inner is None:
        return None, None
    p = ctypes.c_void_p.from_address(id(inner) + 3 * ctypes.sizeof(ctypes.c_void_p)).value
    lib.SSL_get_version.restype = ctypes.c_char_p
    lib.SSL_get_version.argtypes = [ctypes.c_void_p]
    if not p or (lib.SSL_get_version(p) or b"").decode() != o.version():   # safety check
        return None, None
    return lib, p


def negotiated_group(o):
    """Key-exchange group actually negotiated on this connection (e.g. 'X25519MLKEM768'), or ''."""
    lib, p = _ssl_ptr(o)
    if not p:
        return ""
    try:
        lib.SSL_get0_group_name.restype = ctypes.c_char_p          # OpenSSL >= 3.2
        lib.SSL_get0_group_name.argtypes = [ctypes.c_void_p]
        name = lib.SSL_get0_group_name(p)
        if name:
            return name.decode()
    except AttributeError:
        pass
    lib.SSL_ctrl.restype = ctypes.c_long                            # SSL_get_negotiated_group()
    lib.SSL_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_void_p]
    gid = lib.SSL_ctrl(p, 134, 0, None)
    lib.SSL_group_to_name.restype = ctypes.c_char_p
    lib.SSL_group_to_name.argtypes = [ctypes.c_void_p, ctypes.c_int]
    n = lib.SSL_group_to_name(p, gid & 0xFFFF) if gid else None
    return n.decode() if n else ("0x%04x" % gid if gid else "")


def enforce_group(o):
    """Fail closed: abort unless the negotiated group is one the policy file allows.
    (If OpenSSL cannot parse the policy file it silently falls back to its defaults.)
    Returns the negotiated group name."""
    g = negotiated_group(o)
    allowed = [x.strip() for x in active_policy()["groups"].split(":") if x.strip()]
    if allowed and g.lower() not in [x.lower() for x in allowed]:
        raise PolicyError("negotiated key exchange %r is not allowed by policy %s" % (g or "unknown", allowed))
    return g


def server_context(cert, key, ca, require_client_cert=True):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    if require_client_cert:
        ctx.load_verify_locations(ca)
        ctx.verify_mode = ssl.CERT_REQUIRED      # handshake fails without a valid client cert
    ctx.options |= ssl.OP_NO_TICKET              # every run is a full handshake
    no_auto_chain(ctx)
    return ctx


def client_context(ca, cert=None, key=None, check_hostname=True):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(ca)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = check_hostname
    if cert:
        ctx.load_cert_chain(cert, key)
    no_auto_chain(ctx)
    return ctx


def policy_text(groups=None, sigalgs=None, providers=None):
    """OpenSSL config text. groups / sigalgs are colon-separated OpenSSL names."""
    lines = ["openssl_conf = openssl_init", "", "[openssl_init]", "ssl_conf = ssl_sect"]
    if providers:
        lines.append("providers = provider_sect")
    lines += ["", "[ssl_sect]", "system_default = system_default_sect", "", "[system_default_sect]",
              "MinProtocol = TLSv1.3"]
    if groups:
        lines.append("Groups = %s" % groups)
    if sigalgs:
        lines.append("SignatureAlgorithms = %s" % sigalgs)
    if providers:
        lines += ["", "[provider_sect]"]
        lines += ["%s = %s_sect" % (p, p) for p in providers]
        for p in providers:
            lines += ["", "[%s_sect]" % p, "activate = 1"]
    return "\n".join(lines) + "\n"


def active_policy():
    """What this process was started with (for log files)."""
    path = os.environ.get("OPENSSL_CONF")
    out = {"openssl": ssl.OPENSSL_VERSION, "policy_file": path or "", "groups": "", "sigalgs": "",
           "send_ca": bool(os.environ.get("PQ_SEND_CA"))}
    if path and os.path.exists(path):
        for line in open(path):
            k, _, v = line.partition("=")
            if k.strip() == "Groups":
                out["groups"] = v.strip()
            elif k.strip() == "SignatureAlgorithms":
                out["sigalgs"] = v.strip()
    return out


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("policy", help="write an endpoint policy file")
    p.add_argument("--out", required=True)
    p.add_argument("--groups", help="e.g. X25519MLKEM768  or  X25519MLKEM768:X25519")
    p.add_argument("--sigalgs", help="e.g. mldsa44:mldsa65  (omit to leave the library default)")
    p.add_argument("--providers", nargs="*", help="e.g. default oqsprovider")
    sub.add_parser("show", help="print the policy this process runs under")
    a = ap.parse_args()
    if a.cmd == "policy":
        with open(a.out, "w") as f:
            f.write(policy_text(a.groups, a.sigalgs, a.providers))
        print("wrote", os.path.abspath(a.out))
        print("start the endpoint with:  OPENSSL_CONF=%s python ..." % os.path.abspath(a.out))
    else:
        print(active_policy())


if __name__ == "__main__":
    sys.exit(main())
