#!/usr/bin/env python3
"""
hybrid_cert.py - hybrid X.509 certificates: one credential, two signatures.

Construction (ITU-T X.509 (10/2019) clause 9.8, "alternative public key and
alternative signature"):

  * SubjectPublicKeyInfo and signatureAlgorithm/signatureValue are ordinary
    classical X.509 (RSA-2048 or ECDSA P-256). An unmodified TLS stack uses
    only these fields.
  * Three NON-critical extensions carry the post-quantum part:
      2.5.29.72 subjectAltPublicKeyInfo  SubjectPublicKeyInfo of the PQ key
      2.5.29.73 altSignatureAlgorithm    AlgorithmIdentifier of the issuer's PQ algorithm
      2.5.29.74 altSignatureValue        BIT STRING, issuer's PQ signature
  * The PQ signature is computed over the preTBSCertificate = the final
    TBSCertificate with the altSignatureValue extension removed (this resolves
    the self-reference). The classical signature is then computed over the
    full TBSCertificate, so it also covers the PQ public key and PQ signature.

Verification modes:
  classical : X.509 classical signature only (what a legacy peer does)
  pq        : PQ signature over the preTBSCertificate only
  both      : both (conjunctive)

CLI:
  python hybrid_cert.py make   --out certs/hybrid --classical ecdsa-p256 --pq mldsa65 --server-name strangebit.com
  python hybrid_cert.py verify --ca certs/hybrid/ecdsa-p256+mldsa65/ca.pem \
                               --cert certs/hybrid/ecdsa-p256+mldsa65/server.pem --mode both
  python hybrid_cert.py show   --cert certs/hybrid/ecdsa-p256+mldsa65/server.pem
"""
import argparse
import base64
import datetime
import json
import os
import sys

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pyoqs  # noqa: E402

OID_ALT_SPKI = "2.5.29.72"
OID_ALT_SIG_ALG = "2.5.29.73"
OID_ALT_SIG_VAL = "2.5.29.74"

PQ_OIDS = {                       # algorithm -> OID used in AlgorithmIdentifier
    "mldsa44": "2.16.840.1.101.3.4.3.17",          # FIPS 204
    "mldsa65": "2.16.840.1.101.3.4.3.18",          # FIPS 204
    "slh-dsa-sha2-128s": "2.16.840.1.101.3.4.3.20",  # FIPS 205
    "slh-dsa-sha2-128f": "2.16.840.1.101.3.4.3.21",  # FIPS 205
    "falcon512": "1.3.9999.3.11",                  # OQS experimental OID (FIPS 206 has none yet)
}
OID_TO_PQ = {v: k for k, v in PQ_OIDS.items()}
CLASSICAL = ("rsa2048", "ecdsa-p256")


class HybridError(Exception):
    pass


# ------------------------------------------------------------------ minimal DER
def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def read_tlv(buf, off=0):
    """-> (tag, content_start, content_end). Definite lengths only (DER)."""
    if off + 2 > len(buf):
        raise HybridError("truncated DER")
    tag, l0 = buf[off], buf[off + 1]
    p = off + 2
    if l0 & 0x80:
        n = l0 & 0x7F
        if n == 0 or n > 4 or p + n > len(buf):
            raise HybridError("bad DER length")
        length = int.from_bytes(buf[p:p + n], "big")
        p += n
    else:
        length = l0
    if p + length > len(buf):
        raise HybridError("DER length exceeds buffer")
    return tag, p, p + length


def children(buf, start, end):
    out, p = [], start
    while p < end:
        t, s, e = read_tlv(buf, p)
        out.append((t, p, s, e))
        p = e
    return out


def oid_der(dotted):
    parts = [int(x) for x in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for v in parts[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        body += bytes(reversed(enc))
    return tlv(0x06, body)


def oid_str(der_content):
    vals, v = [], 0
    for b in der_content:
        v = (v << 7) | (b & 0x7F)
        if not b & 0x80:
            vals.append(v)
            v = 0
    first = vals[0]
    a = 0 if first < 40 else (1 if first < 80 else 2)
    return ".".join(str(x) for x in [a, first - 40 * a] + vals[1:])


def alg_id(pq):
    return tlv(0x30, oid_der(PQ_OIDS[pq]))            # parameters absent (FIPS 204/205 style)


def spki(pq, pk):
    return tlv(0x30, alg_id(pq) + tlv(0x03, b"\x00" + pk))


def parse_alg_id(der):
    t, s, e = read_tlv(der)
    if t != 0x30:
        raise HybridError("AlgorithmIdentifier is not a SEQUENCE")
    kids = children(der, s, e)
    if not kids or kids[0][0] != 0x06:
        raise HybridError("AlgorithmIdentifier without OID")
    oid = oid_str(der[kids[0][2]:kids[0][3]])
    if oid not in OID_TO_PQ:
        raise HybridError("unknown PQ algorithm OID %s" % oid)
    if len(kids) != 1:
        raise HybridError("unexpected AlgorithmIdentifier parameters")
    return OID_TO_PQ[oid]


def parse_spki(der):
    t, s, e = read_tlv(der)
    kids = children(der, s, e)
    if t != 0x30 or len(kids) != 2 or kids[1][0] != 0x03:
        raise HybridError("bad subjectAltPublicKeyInfo")
    alg = parse_alg_id(der[kids[0][1]:kids[0][3]])
    bits = der[kids[1][2]:kids[1][3]]
    if not bits or bits[0] != 0:
        raise HybridError("bad BIT STRING")
    return alg, bits[1:]


def parse_bitstring(der):
    t, s, e = read_tlv(der)
    if t != 0x03 or e - s < 1 or der[s] != 0:
        raise HybridError("bad altSignatureValue")
    return der[s + 1:e]


def pre_tbs(tbs):
    """TBSCertificate with the altSignatureValue extension removed (and checks it was there once)."""
    t, s, e = read_tlv(tbs)
    if t != 0x30:
        raise HybridError("TBSCertificate is not a SEQUENCE")
    kids = children(tbs, s, e)
    out = b""
    found = 0
    for tag, off, cs, ce in kids:
        if tag != 0xA3:
            out += tbs[off:ce]
            continue
        st, ss, se = read_tlv(tbs, cs)                      # Extensions ::= SEQUENCE OF Extension
        keep = b""
        for etag, eoff, es, ee in children(tbs, ss, se):
            ek = children(tbs, es, ee)
            if ek and ek[0][0] == 0x06 and oid_str(tbs[ek[0][2]:ek[0][3]]) == OID_ALT_SIG_VAL:
                found += 1
                continue
            keep += tbs[eoff:ee]
        out += tlv(0xA3, tlv(0x30, keep))
    if found != 1:
        raise HybridError("expected exactly one altSignatureValue extension, found %d" % found)
    return tlv(0x30, out)


# ------------------------------------------------------------------ keys
def classical_key(kind):
    if kind == "rsa2048":
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)
    if kind == "ecdsa-p256":
        return ec.generate_private_key(ec.SECP256R1())
    raise ValueError(kind)


def save_classical(path, key):
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))


def save_pq(path, alg, pk, sk):
    """Plain PQ key file. tpm_keystore.py replaces it with a TPM-sealed one."""
    doc = {"format": "pqkey-v1", "alg": alg, "pk": base64.b64encode(pk).decode(),
           "sk": base64.b64encode(sk).decode()}
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(doc, f)


def load_pq(path):
    """-> (alg, pk, sk). Understands plain files and TPM-sealed ones."""
    with open(path) as f:
        doc = json.load(f)
    if doc.get("format") == "pqkey-v1":
        return doc["alg"], base64.b64decode(doc["pk"]), base64.b64decode(doc["sk"])
    if doc.get("format", "").startswith("pqkey-tpm"):
        raise HybridError("%s is TPM-protected: use hybrid_tls.Endpoint (unsealed per signature)" % path)
    raise HybridError("unknown PQ key file format in %s" % path)


# ------------------------------------------------------------------ issue
def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "5G-PQ testbed"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ext(oid, der):
    return x509.UnrecognizedExtension(ObjectIdentifier(oid), der)


def issue(subject_cn, subj_cl_key, subj_pq_alg, subj_pq_pk,
          issuer_cn, iss_cl_key, iss_pq_alg, iss_pq_sk, role, days=365, san=None,
          alt_sig_hook=None, alt_alg_override=None):
    """alt_sig_hook / alt_alg_override exist only for the attack tests (hybrid_tests.py)."""
    digest = hashes.SHA256()
    now = datetime.datetime.now(datetime.timezone.utc)
    issuer_pub = iss_cl_key.public_key()
    b = (x509.CertificateBuilder()
         .subject_name(_name(subject_cn)).issuer_name(_name(issuer_cn))
         .public_key(subj_cl_key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=days))
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(subj_cl_key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_pub), critical=False))
    if role == "ca":
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                            critical=True)
    else:
        b = b.add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        b = b.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False),
                            critical=True)
        eku = ExtendedKeyUsageOID.SERVER_AUTH if role == "server" else ExtendedKeyUsageOID.CLIENT_AUTH
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        if san:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False)
    b = b.add_extension(_ext(OID_ALT_SPKI, spki(subj_pq_alg, subj_pq_pk)), critical=False)
    b = b.add_extension(_ext(OID_ALT_SIG_ALG, alg_id(alt_alg_override or iss_pq_alg)), critical=False)
    pre = b.sign(iss_cl_key, digest).tbs_certificate_bytes          # preTBSCertificate
    alt_sig = pyoqs.Sig(iss_pq_alg).sign(pre, iss_pq_sk)
    if alt_sig_hook:
        alt_sig = alt_sig_hook(alt_sig)
    b = b.add_extension(_ext(OID_ALT_SIG_VAL, tlv(0x03, b"\x00" + alt_sig)), critical=False)
    cert = b.sign(iss_cl_key, digest)
    if pre_tbs(cert.tbs_certificate_bytes) != pre:                    # construction self-check
        raise HybridError("preTBSCertificate mismatch after final signing")
    return cert


def make_set(out, classical, pq, server_name, days=365):
    """CA + server + client hybrid credentials in <out>/<classical>+<pq>/."""
    d = os.path.join(out, "%s+%s" % (classical, pq))
    os.makedirs(d, exist_ok=True)
    sig = pyoqs.Sig(pq)
    ca_cn = "5G-PQ hybrid CA (%s+%s)" % (classical, pq)
    ca_cl = classical_key(classical)
    ca_pk, ca_sk = sig.keypair()
    ca = issue(ca_cn, ca_cl, pq, ca_pk, ca_cn, ca_cl, pq, ca_sk, "ca", days)
    open(os.path.join(d, "ca.pem"), "wb").write(ca.public_bytes(serialization.Encoding.PEM))
    save_classical(os.path.join(d, "ca.key"), ca_cl)
    save_pq(os.path.join(d, "ca.pqkey"), pq, ca_pk, ca_sk)
    for role, cn in (("server", server_name), ("client", "tunnel-client")):
        k = classical_key(classical)
        pk, sk = sig.keypair()
        c = issue(cn, k, pq, pk, ca_cn, ca_cl, pq, ca_sk, role, days, san=server_name if role == "server" else None)
        open(os.path.join(d, role + ".pem"), "wb").write(c.public_bytes(serialization.Encoding.PEM))
        save_classical(os.path.join(d, role + ".key"), k)
        save_pq(os.path.join(d, role + ".pqkey"), pq, pk, sk)
    return d


# ------------------------------------------------------------------ inspect / verify
def _ext_value(cert, oid):
    try:
        return cert.extensions.get_extension_for_oid(ObjectIdentifier(oid)).value.value
    except x509.ExtensionNotFound:
        return None


def pq_public_key(cert):
    """-> (alg, pk) from subjectAltPublicKeyInfo, or None for a classical-only certificate."""
    der = _ext_value(cert, OID_ALT_SPKI)
    return parse_spki(der) if der is not None else None


def verify_classical(cert, issuer):
    try:
        cert.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError, TypeError) as e:
        raise HybridError("classical signature invalid: %s" % (e or type(e).__name__))


def verify_pq(cert, issuer):
    iss = pq_public_key(issuer)
    if iss is None:
        raise HybridError("issuer has no PQ public key (subjectAltPublicKeyInfo)")
    sig_alg_der = _ext_value(cert, OID_ALT_SIG_ALG)
    sig_der = _ext_value(cert, OID_ALT_SIG_VAL)
    if sig_alg_der is None or sig_der is None:
        raise HybridError("certificate carries no PQ signature")
    alg = parse_alg_id(sig_alg_der)
    if alg != iss[0]:
        raise HybridError("altSignatureAlgorithm %s does not match issuer PQ key %s" % (alg, iss[0]))
    if cert.issuer != issuer.subject:
        raise HybridError("issuer name mismatch")
    if not pyoqs.Sig(alg).verify(pre_tbs(cert.tbs_certificate_bytes), parse_bitstring(sig_der), iss[1]):
        raise HybridError("PQ signature invalid")


def verify(cert, issuer, mode="both"):
    if mode not in ("classical", "pq", "both"):
        raise ValueError(mode)
    if mode in ("classical", "both"):
        verify_classical(cert, issuer)
    if mode in ("pq", "both"):
        verify_pq(cert, issuer)
    now = datetime.datetime.now(datetime.timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise HybridError("certificate outside its validity period")


def load_cert(path):
    data = open(path, "rb").read()
    return x509.load_pem_x509_certificate(data) if b"-----BEGIN" in data else x509.load_der_x509_certificate(data)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("make")
    m.add_argument("--out", default="certs/hybrid")
    m.add_argument("--classical", choices=CLASSICAL, required=True)
    m.add_argument("--pq", choices=sorted(PQ_OIDS), required=True)
    m.add_argument("--server-name", default="strangebit.com")
    m.add_argument("--days", type=int, default=365)
    v = sub.add_parser("verify")
    v.add_argument("--ca", required=True)
    v.add_argument("--cert", required=True)
    v.add_argument("--mode", choices=("classical", "pq", "both"), default="both")
    s = sub.add_parser("show")
    s.add_argument("--cert", required=True)
    a = ap.parse_args()
    if a.cmd == "make":
        d = make_set(a.out, a.classical, a.pq, a.server_name, a.days)
        print("%s  %s" % (d, {f: os.path.getsize(os.path.join(d, f)) for f in sorted(os.listdir(d))}))
    elif a.cmd == "verify":
        ca, c = load_cert(a.ca), load_cert(a.cert)
        try:
            if c.subject != ca.subject:
                verify(ca, ca, a.mode)
            verify(c, ca, a.mode)
            print("OK (%s)" % a.mode)
        except HybridError as e:
            print("REJECTED (%s): %s" % (a.mode, e))
            return 1
    else:
        c = load_cert(a.cert)
        pq = pq_public_key(c)
        print("subject      :", c.subject.rfc4514_string())
        print("classical    :", c.signature_algorithm_oid._name, type(c.public_key()).__name__)
        print("PQ key       :", "%s, %d bytes" % (pq[0], len(pq[1])) if pq else "none")
        sa = _ext_value(c, OID_ALT_SIG_ALG)
        sv = _ext_value(c, OID_ALT_SIG_VAL)
        print("PQ signature :", "%s, %d bytes" % (parse_alg_id(sa), len(parse_bitstring(sv))) if sa and sv else "none")
        print("DER size     :", len(c.public_bytes(serialization.Encoding.DER)), "bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
