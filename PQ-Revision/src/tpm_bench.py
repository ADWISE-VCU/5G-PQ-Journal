#!/usr/bin/env python3
"""
tpm_bench.py - per-step cost of TPM-protected PQ key recovery (reviewer comment 11).

For each PQ algorithm a fresh key pair is made, sealed in the TPM given by
PQ_TPM_TCTI and then recovered + used + wiped RUNS times. Every step is timed
separately inside one process (no command-line tools, so no process start-up
in the numbers):
  parent_ms   persistent storage-key handle (first call only; cached afterwards)
  load_ms     TPM2_Load of the sealed KEK object
  session_ms  salted, encrypted session (+ TPM2_PolicyPCR when a PCR policy is used)
  unseal_ms   TPM2_Unseal (KEK returned encrypted on the bus)
  flush_ms    TPM2_FlushContext (object + session)
  decrypt_ms  AES-256-GCM decryption of the PQ private key on the host
  sign_ms     PQ signature (liboqs)
  wipe_ms     overwrite of key material
  attest_ms   TPM2_Certify of the sealed object by the AK (separate measurement)
Baseline: the same signature with the private key read from a plain file.

Usage:
  PQ_TPM_TCTI=mssim:host=127.0.0.1,port=2321 python tpm_bench.py --runs 100 --out tpm_bench.csv
"""
import argparse
import base64
import csv
import json
import math
import os
import statistics
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hybrid_cert as hc  # noqa: E402
import pyoqs  # noqa: E402
import tpm_keystore as tk  # noqa: E402

STEPS = ["parent_ms", "load_ms", "session_ms", "unseal_ms", "flush_ms", "decrypt_ms", "sign_ms", "wipe_ms"]


def stats(v):
    if not v:
        return {}
    m = statistics.mean(v)
    sd = statistics.stdev(v) if len(v) > 1 else 0.0
    h = 1.96 * sd / math.sqrt(len(v)) if len(v) > 1 else 0.0
    return {"n": len(v), "mean": m, "median": statistics.median(v), "sd": sd, "ci_lo": m - h, "ci_hi": m + h}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--algs", nargs="+", default=["mldsa44", "mldsa65", "falcon512", "slh-dsa-sha2-128f",
                                                   "slh-dsa-sha2-128s"])
    ap.add_argument("--runs", type=int, default=100)
    ap.add_argument("--warmup", type=int, default=5)
    ap.add_argument("--pcrs", nargs="+", default=["", "sha256:7"], help="'' = no PCR policy")
    ap.add_argument("--out", default="tpm_bench.csv")
    a = ap.parse_args()

    t = tk.tpm()
    info = t.info()
    print("TPM:", json.dumps(info), " ESAPI+TCTI init %.2f ms" % t.init_ms)
    work = tempfile.mkdtemp(prefix="tpm_bench_")
    rows, summary = [], []
    msg = os.urandom(48)                      # size of a TLS 1.3 SHA-384 channel binding
    for alg in a.algs:
        sig = pyoqs.Sig(alg)
        pk, sk = sig.keypair()
        plain = os.path.join(work, alg + ".pqkey")
        # baseline: plain key file
        base = []
        for i in range(a.warmup + a.runs):
            hc.save_pq(plain, alg, pk, sk)
            t0 = time.perf_counter()
            _, _, k = hc.load_pq(plain)
            s = sig.sign(msg, k)
            dt = (time.perf_counter() - t0) * 1e3
            assert sig.verify(msg, s, pk)
            if i >= a.warmup:
                base.append(dt)
                rows.append({"alg": alg, "variant": "plain-file", "run": i - a.warmup + 1, "total_ms": "%.4f" % dt,
                             "key_bytes": len(sk)})
        summary.append(dict(alg=alg, variant="plain-file", step="total_ms", key_bytes=len(sk), **stats(base)))
        for pcrs in a.pcrs:
            hc.save_pq(plain, alg, pk, sk)
            prot = os.path.join(work, "%s_%s.pqkey" % (alg, pcrs.replace(":", "_") or "nopcr"))
            doc = tk.protect(plain, prot, pcrs, with_ak=True, shred=False)
            variant = "tpm" + ("+pcr(%s)" % pcrs if pcrs else "")
            per = {k: [] for k in STEPS + ["total_ms", "attest_ms"]}
            t._srk = None                                  # first run of each variant pays the handle lookup
            for i in range(a.warmup + a.runs):
                tm = {}
                t0 = time.perf_counter()
                s = tk.sign(doc, msg, tm)
                tm["total_ms"] = (time.perf_counter() - t0) * 1e3
                assert sig.verify(msg, s, pk)
                ta = {}
                tk.attest(doc, msg, ta)
                tm["attest_ms"] = ta["attest_ms"]
                if i >= a.warmup:
                    row = {"alg": alg, "variant": variant, "run": i - a.warmup + 1, "key_bytes": len(sk)}
                    row.update({k: "%.4f" % v for k, v in tm.items()})
                    rows.append(row)
                    for k, v in tm.items():
                        per[k].append(v)
            for k, v in per.items():
                summary.append(dict(alg=alg, variant=variant, step=k, key_bytes=len(sk), **stats(v)))
            print("%-18s %-18s total %7.2f ms (unseal %.2f, load %.2f, session %.2f, decrypt %.3f, sign %.2f) "
                  "attest %.2f ms | plain-file %.2f ms" % (
                      alg, variant, statistics.mean(per["total_ms"]), statistics.mean(per["unseal_ms"]),
                      statistics.mean(per["load_ms"]), statistics.mean(per["session_ms"]),
                      statistics.mean(per["decrypt_ms"]), statistics.mean(per["sign_ms"]),
                      statistics.mean(per["attest_ms"]), statistics.mean(base)), flush=True)
    fields = ["alg", "variant", "run", "key_bytes", "total_ms"] + STEPS + ["attest_ms"]
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)
    sp = a.out.replace(".csv", "_summary.csv")
    with open(sp, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["alg", "variant", "step", "key_bytes", "n", "mean", "median", "sd",
                                          "ci_lo", "ci_hi"])
        w.writeheader()
        for r in summary:
            w.writerow({k: ("%.4f" % v if isinstance(v, float) else v) for k, v in r.items()})
    with open(a.out.replace(".csv", "_tpm_info.json"), "w") as f:
        json.dump(dict(info, esys_init_ms=t.init_ms), f, indent=1)
    print("wrote %s, %s and %s" % (a.out, sp, a.out.replace(".csv", "_tpm_info.json")))


if __name__ == "__main__":
    sys.exit(main())
