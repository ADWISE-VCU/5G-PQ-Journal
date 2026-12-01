#!/usr/bin/env python3
"""
gen_certs.py - build a small PKI (CA, tunnel server, tunnel client) per algorithm.

For every algorithm it writes  <out>/<alg>/{ca,server,client}.{pem,key}

Two back ends:
  * OPENSSL not set  -> keys and certificates made in Python (cryptography):
                        rsa2048, ecdsa-p256, mldsa44, mldsa65
  * OPENSSL=/path/to/openssl  -> everything made with that OpenSSL command line,
                        which must have the needed provider loaded (OPENSSL_CONF).
                        Use this for Falcon, SLH-DSA and the OQS composite hybrids.

Algorithms (name used for folders -> OpenSSL names tried in order):
  classical : rsa2048, ecdsa-p256
  pure PQ   : mldsa44, mldsa65, falcon512, slh-dsa-sha2-128f, slh-dsa-sha2-128s
  OQS composite hybrids (one key = classical || PQ, one signature = both):
              p256_mldsa44, rsa3072_mldsa44, p384_mldsa65, p256_falcon512, rsa3072_falcon512

Usage:
  OPENSSL_CONF=$PWD/oqs.cnf OPENSSL=$ENV/bin/openssl \
      python gen_certs.py --out certs/pq --server-name strangebit.com --algs falcon512 slh-dsa-sha2-128f

--server-name must equal SERVER_HOSTNAME in the tunnel client's config file.
"""
import argparse
import datetime
import os
import subprocess
import sys

PY_ALGS = ("rsa2048", "ecdsa-p256", "mldsa44", "mldsa65")

# folder name -> (genpkey -algorithm candidates, extra -pkeyopt, sign with -sha256?)
CLI_ALGS = {
    "rsa2048":           (["RSA"], ["rsa_keygen_bits:2048"], True),
    "ecdsa-p256":        (["EC"], ["ec_paramgen_curve:P-256"], True),
    "mldsa44":           (["mldsa44", "ML-DSA-44"], [], False),
    "mldsa65":           (["mldsa65", "ML-DSA-65"], [], False),
    "falcon512":         (["falcon512"], [], False),
    "slh-dsa-sha2-128f": (["SLH-DSA-SHA2-128f", "slhdsasha2128f"], [], False),
    "slh-dsa-sha2-128s": (["SLH-DSA-SHA2-128s", "slhdsasha2128s"], [], False),
    "p256_mldsa44":      (["p256_mldsa44"], [], False),
    "rsa3072_mldsa44":   (["rsa3072_mldsa44"], [], False),
    "p384_mldsa65":      (["p384_mldsa65"], [], False),
    "p256_falcon512":    (["p256_falcon512"], [], False),
    "rsa3072_falcon512": (["rsa3072_falcon512"], [], False),
}


# ---------------------------------------------------------------- Python back end
def gen_python(alg, out, server_name, days):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        mldsa = None

    def new_key():
        if alg == "rsa2048":
            return rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if alg == "ecdsa-p256":
            return ec.generate_private_key(ec.SECP256R1())
        if mldsa is None:
            sys.exit("this 'cryptography' build has no ML-DSA support; upgrade it or set OPENSSL=")
        return {"mldsa44": mldsa.MLDSA44PrivateKey, "mldsa65": mldsa.MLDSA65PrivateKey}[alg].generate()

    digest = None if alg.startswith("mldsa") else hashes.SHA256()
    nm = lambda cn: x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "5G-PQ testbed"),
                               x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def build(subject_cn, key, issuer_cn, issuer_key, role):
        now = datetime.datetime.now(datetime.timezone.utc)
        b = (x509.CertificateBuilder().subject_name(nm(subject_cn)).issuer_name(nm(issuer_cn))
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(now - datetime.timedelta(minutes=5))
             .not_valid_after(now + datetime.timedelta(days=days))
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
                            critical=False))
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
            if role == "server":
                b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(server_name)]), critical=False)
        return b.sign(issuer_key, digest)

    def save(stem, cert, key):
        with open(os.path.join(d, stem + ".pem"), "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        path = os.path.join(d, stem + ".key")
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))

    d = os.path.join(out, alg)
    os.makedirs(d, exist_ok=True)
    ca_cn = "5G-PQ test CA (%s)" % alg
    ca_key = new_key()
    save("ca", build(ca_cn, ca_key, ca_cn, ca_key, "ca"), ca_key)
    for role, cn in (("server", server_name), ("client", "tunnel-client")):
        k = new_key()
        save(role, build(cn, k, ca_cn, ca_key, role), k)
    return d


# ---------------------------------------------------------------- OpenSSL CLI back end
def gen_cli(alg, out, server_name, days, ossl):
    names, pkeyopts, sha = CLI_ALGS[alg]
    d = os.path.join(out, alg)
    os.makedirs(d, exist_ok=True)

    def run(*a):
        r = subprocess.run([ossl, *a], cwd=d, capture_output=True, text=True)
        if r.returncode:
            sys.exit("openssl %s failed:\n%s" % (" ".join(a[:3]), r.stderr.strip()[-600:]))

    def genkey(path):
        for n in names:
            args = ["genpkey", "-algorithm", n, "-out", path]
            for o in pkeyopts:
                args += ["-pkeyopt", o]
            r = subprocess.run([ossl, *args], cwd=d, capture_output=True, text=True)
            if r.returncode == 0:
                return n
        sys.exit("this OpenSSL cannot generate %s (tried %s). Is the provider loaded via OPENSSL_CONF?"
                 % (alg, ", ".join(names)))

    dig = ["-sha256"] if sha else []
    with open(os.path.join(d, "req.cnf"), "w") as f:   # independent of the system openssl.cnf
        f.write("[req]\ndistinguished_name = dn\n[dn]\n")
    used = genkey("ca.key")
    run("req", "-new", "-x509", "-config", "req.cnf", "-key", "ca.key", *dig,
        "-subj", "/O=5G-PQ testbed/CN=5G-PQ test CA (%s)" % alg, "-days", str(days), "-out", "ca.pem",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    for role, cn in (("server", server_name), ("client", "tunnel-client")):
        with open(os.path.join(d, role + ".ext"), "w") as f:
            f.write("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n")
            f.write("extendedKeyUsage=%s\n" % ("serverAuth" if role == "server" else "clientAuth"))
            f.write("subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")
            if role == "server":
                f.write("subjectAltName=DNS:%s\n" % server_name)
        genkey(role + ".key")
        run("req", "-new", "-config", "req.cnf", "-key", role + ".key", *dig,
            "-subj", "/O=5G-PQ testbed/CN=%s" % cn, "-out", role + ".csr")
        run("x509", "-req", "-in", role + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
            *dig, "-days", str(days), "-extfile", role + ".ext", "-out", role + ".pem")
        for junk in (role + ".csr", role + ".ext"):
            os.remove(os.path.join(d, junk))
    for junk in ("req.cnf", "ca.srl"):
        if os.path.exists(os.path.join(d, junk)):
            os.remove(os.path.join(d, junk))
    for k in ("ca.key", "server.key", "client.key"):
        os.chmod(os.path.join(d, k), 0o600)
    return d, used


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="certs")
    ap.add_argument("--server-name", default="tunnel-server")
    ap.add_argument("--days", type=int, default=365)
    ap.add_argument("--algs", nargs="+", default=list(PY_ALGS))
    a = ap.parse_args()
    ossl = os.environ.get("OPENSSL")
    for alg in a.algs:
        if alg not in CLI_ALGS:
            sys.exit("unknown algorithm %r (known: %s)" % (alg, ", ".join(CLI_ALGS)))
        if ossl:
            d, used = gen_cli(alg, a.out, a.server_name, a.days, ossl)
        elif alg in PY_ALGS:
            d, used = gen_python(alg, a.out, a.server_name, a.days), "python"
        else:
            sys.exit("%s needs the OpenSSL command line: set OPENSSL=/path/to/openssl" % alg)
        sizes = {f: os.path.getsize(os.path.join(d, f)) for f in sorted(os.listdir(d)) if f.endswith(".pem")}
        print("%-20s %-18s %s" % (alg, used, sizes))


if __name__ == "__main__":
    main()
