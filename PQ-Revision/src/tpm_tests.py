#!/usr/bin/env python3
"""
tpm_tests.py - security tests for TPM key custody and attestation (comments 9, 10, 12).

Needs two TPMs: device A (PQ_TPM_TCTI) and device B (--tcti-b), e.g. two simulator
instances, or a simulator plus the hardware TPM. Device A's PCR 16 is extended
and reset during the test (PCR 16 is the resettable debug PCR).

Usage (from the tunnel's src/ directory):
  PQ_TPM_TCTI=mssim:host=127.0.0.1,port=2321 \
  python tpm_tests.py --set certs/hybrid/ecdsa-p256+mldsa65 --tcti-b mssim:host=127.0.0.1,port=2331 \
                      --providers default oqsprovider
Writes tpm_tests.csv and prints a PASS/FAIL table.
"""
import argparse
import base64
import copy
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import hybrid_cert as hc  # noqa: E402
import hybrid_tests as ht  # noqa: E402
import pq_tls  # noqa: E402
import pyoqs  # noqa: E402
import tpm_keystore as tk  # noqa: E402

PY = sys.executable
TLS = os.path.join(HERE, "hybrid_tls.py")


def run_in_tpm(tcti, code):
    """Run a snippet against another TPM in a fresh process (one ESAPI context per process)."""
    env = dict(os.environ, PQ_TPM_TCTI=tcti)
    r = subprocess.run([PY, "-c", code], env=env, capture_output=True, text=True, cwd=HERE, timeout=120)
    return r.returncode, (r.stdout + r.stderr).strip().splitlines()[-1:] or [""]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", required=True)
    ap.add_argument("--tcti-b", required=True, help="TCTI of a second TPM (device B)")
    ap.add_argument("--providers", nargs="*", default=None)
    ap.add_argument("--pcr", type=int, default=16)
    ap.add_argument("--out", default="tpm_tests.csv")
    a = ap.parse_args()
    d = os.path.abspath(a.set)
    work = tempfile.mkdtemp(prefix="tpm_tests_")
    pol = os.path.join(work, "hybrid_kex.cnf")
    open(pol, "w").write(pq_tls.policy_text("X25519MLKEM768", None, a.providers))
    env = dict(os.environ, OPENSSL_CONF=pol)
    pcrs = "sha256:%d" % a.pcr
    t = tk.tpm()
    t.pcr_reset(a.pcr)
    rows = []

    def record(tid, case, expected, observed, reason, prop):
        ok = observed == expected
        rows.append({"id": tid, "case": case, "expected": expected, "observed": observed,
                     "result": "PASS" if ok else "FAIL", "reason": reason, "property": prop})
        print("%-4s %-4s %-62s exp=%-15s got=%-15s %s" % ("PASS" if ok else "FAIL", tid, case[:62], expected,
                                                          observed, reason[:80]), flush=True)

    def attempt(fn):
        try:
            fn()
            return "accept", ""
        except Exception as e:                         # noqa: BLE001 - every failure is a rejection here
            return "reject", "%s: %s" % (type(e).__name__, str(e)[:120])

    # ---- device A credentials: client PQ key sealed in TPM A with PCR policy + AK
    shutil.copy(os.path.join(d, "client.pqkey"), os.path.join(work, "client_plain.pqkey"))
    keyA = os.path.join(work, "client_tpmA.pqkey")
    tk.protect(os.path.join(work, "client_plain.pqkey"), keyA, pcrs, with_ak=True, shred=False)
    docA = tk.load_doc(keyA)
    reg = os.path.join(work, "ak_registry.json")
    subprocess.run([PY, os.path.join(HERE, "tpm_keystore.py"), "enroll", "--key", keyA, "--registry", reg],
                   check=True, capture_output=True, env=os.environ)
    pkA = base64.b64decode(docA["pk"])
    msg = os.urandom(48)

    # ---- custody (comment 9)
    o, r = attempt(lambda: pyoqs.Sig(docA["alg"]).verify(msg, tk.sign(docA, msg), pkA) or (_ for _ in ()).throw(
        ValueError("bad signature")))
    record("K01", "sealed key recovered on its own TPM in the sealed PCR state", "accept", o, r, "custody works")
    code = ("import tpm_keystore as tk, os; t=tk.tpm(); t.srk(); d=tk.load_doc(%r); tk.sign(d, b'x')" % keyA)
    rc, out = run_in_tpm(a.tcti_b, code)
    record("K02", "key file copied to device B (other TPM) and used there", "reject",
           "accept" if rc == 0 else "reject", out[0], "blob bound to the TPM that sealed it")
    bad = copy.deepcopy(docA)
    ct = bytearray(base64.b64decode(bad["enc"]["ct"]))
    ct[len(ct) // 2] ^= 1
    bad["enc"]["ct"] = base64.b64encode(bytes(ct)).decode()
    record("K03", "encrypted PQ key modified on disk", "reject", *attempt(lambda: tk.sign(bad, msg)),
           "AES-GCM integrity")
    bad = copy.deepcopy(docA)
    pv = bytearray(base64.b64decode(bad["tpm"]["sealed_private"]))
    pv[-3] ^= 1
    bad["tpm"]["sealed_private"] = base64.b64encode(bytes(pv)).decode()
    record("K04", "sealed KEK object modified on disk", "reject", *attempt(lambda: tk.sign(bad, msg)),
           "TPM integrity check on load")
    bad = copy.deepcopy(docA)
    bad["pk"] = base64.b64encode(pyoqs.Sig(docA["alg"]).keypair()[0]).decode()
    record("K05", "public key in the key file swapped (AAD mismatch)", "reject", *attempt(lambda: tk.sign(bad, msg)),
           "key file binds algorithm + public key")
    t.pcr_extend(a.pcr)
    record("K06", "PCR %d changed after sealing (different platform state)" % a.pcr, "reject",
           *attempt(lambda: tk.sign(docA, msg)), "PCR policy enforced by the TPM")
    t.pcr_reset(a.pcr)
    record("K07", "PCR %d restored -> key usable again" % a.pcr, "accept", *attempt(lambda: tk.sign(docA, msg)),
           "policy is state-based, not one-shot")

    # ---- attestation (comment 10), verified exactly as the server does
    bindX, bindY = os.urandom(48), os.urandom(48)
    attX = tk.attest(docA, bindX)
    ak_pem = docA["ak"]["public_pem"]
    policy = bytes.fromhex(docA["tpm"]["policy"])
    record("K08", "genuine attestation for this session and PQ key", "accept",
           *attempt(lambda: tk.verify_attestation(attX, bindX, pkA, ak_pem, policy)), "AK-signed TPM2_Certify")
    record("K09", "attestation replayed into a later session", "reject",
           *attempt(lambda: tk.verify_attestation(attX, bindY, pkA, ak_pem, policy)), "freshness: bound to TLS session")
    pkC = pyoqs.Sig(docA["alg"]).keypair()[0]
    record("K10", "attestation presented with another PQ public key", "reject",
           *attempt(lambda: tk.verify_attestation(attX, bindX, pkC, ak_pem, policy)), "binding to the PQ key")
    tampered = bytearray(attX)
    tampered[20] ^= 1
    record("K11", "attestation bytes modified", "reject",
           *attempt(lambda: tk.verify_attestation(bytes(tampered), bindX, pkA, ak_pem, policy)), "AK signature")
    record("K12", "attestation checked against the enrolled policy of another PCR state", "reject",
           *attempt(lambda: tk.verify_attestation(attX, bindX, pkA, ak_pem, os.urandom(32))),
           "sealed-object policy must match enrolment")
    # device B: own key + AK; its attestation must not vouch for device A's credential
    shutil.copy(os.path.join(d, "client.pqkey"), os.path.join(work, "client_plainB.pqkey"))
    keyB = os.path.join(work, "client_tpmB.pqkey")
    code = ("import tpm_keystore as tk; tk.protect(%r, %r, '', with_ak=True); d=tk.load_doc(%r); "
            "open(%r,'wb').write(tk.attest(d, bytes.fromhex(%r)))" % (
                os.path.join(work, "client_plainB.pqkey"), keyB, keyB, os.path.join(work, "attB.bin"), bindX.hex()))
    rc, out = run_in_tpm(a.tcti_b, code)
    if rc != 0:
        record("K13", "device B attestation for device A's PQ credential", "reject", "error", out[0], "setup failed")
    else:
        attB = open(os.path.join(work, "attB.bin"), "rb").read()
        record("K13", "device B's attestation offered for device A's PQ credential", "reject",
               *attempt(lambda: tk.verify_attestation(attB, bindX, pkA, ak_pem, policy)), "AK bound to the device")
    # exportable (duplicable) object must not be accepted as protected storage
    srk = t.srk()
    tmpl = tk.tpmt_public(tk.ALG_KEYEDHASH, tk.USER_WITH_AUTH | tk.NO_DA, b"\x00\x10", tk.b2(b""))
    try:
        priv, pub = t.create(srk, tmpl, os.urandom(32))
        evil = copy.deepcopy(docA)
        evil["tpm"].update(sealed_private=base64.b64encode(priv).decode(), sealed_public=base64.b64encode(pub).decode(),
                           pcrs="")
        attE = tk.attest(evil, bindX)
        record("K14", "attestation of an exportable (non-fixedTPM) object", "reject",
               *attempt(lambda: tk.verify_attestation(attE, bindX, pkA, ak_pem, None)), "only non-exportable storage")
    except tk.TPMError as e:
        record("K14", "attestation of an exportable (non-fixedTPM) object", "reject", "reject", str(e)[:100],
               "TPM refused to create/certify it")

    # ---- end to end over TLS (hybrid server requiring attestation)
    # simulators serve one TPM connection at a time: release ours while the TLS client uses the TPM
    t.close()
    tk._tpm = None

    def server(extra):
        return ht.Server([PY, TLS, "server", "--dir", d, "--mode", "both", "--policy", "strict", *extra], env,
                         os.path.join(work, "srv_%d.log" % len(rows)))

    def client(extra):
        r = subprocess.run([PY, TLS, "client", "--dir", d, "--host", "127.0.0.1", "--mode", "both", "--policy",
                            "strict", "--runs", "1", "--warmup", "0", "--pqkey", keyA, *extra],
                           env=env, capture_output=True, text=True, timeout=120)
        if "success 1/1" in r.stdout:
            return "accept", ""
        why = [l[8:] for l in r.stdout.splitlines() if l.startswith("reason:")]
        return "reject", (why[0] if why else r.stderr.strip()[-120:])

    def srv_reason(r, s):
        return (s.last_reason() or r) if (not r or "peer closed" in r) else r

    s = server(["--attest", "required", "--ak-registry", reg])
    rec = os.path.join(work, "att_rec.bin")
    o, r = client(["--attest", "--port", str(s.port), "--adv-record-attestation", rec])
    record("K15", "TLS: TPM-protected client key + attestation -> server requiring it", "accept", o, r,
           "end-to-end custody + attestation")
    o, r = client(["--port", str(s.port)])
    record("K16", "TLS: client without attestation -> server requiring it", "reject", o, srv_reason(r, s),
           "attestation policy enforced")
    o, r = client(["--port", str(s.port), "--adv-attestation", rec])
    record("K17", "TLS: attestation recorded in an earlier session replayed", "reject", o, srv_reason(r, s),
           "attestation freshness")
    s.stop()
    open(os.path.join(work, "empty.json"), "w").write("{}")
    s = server(["--attest", "required", "--ak-registry", os.path.join(work, "empty.json")])
    o, r = client(["--attest", "--port", str(s.port)])
    record("K18", "TLS: attested client whose AK was never enrolled", "reject", o, srv_reason(r, s),
           "enrolment required")
    s.stop()

    t = tk.tpm()
    t.pcr_reset(a.pcr)
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    n = sum(r["result"] == "PASS" for r in rows)
    print("\n%d/%d tests passed; TPM A = %s; TPM B = %s; results in %s" % (
        n, len(rows), json.dumps(t.info()), a.tcti_b, a.out))
    shutil.rmtree(work, ignore_errors=True)
    return 0 if n == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
