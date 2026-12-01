#!/usr/bin/env bash
# local_matrix.sh - every certificate algorithm x every key-exchange policy, on ONE PC.
#
# Run from the tunnel's src/ directory:
#     sudo env PY=/path/to/python bash local_matrix.sh
#
# For each combination it runs
#   (a) the handshake-only benchmark   (RUNS handshakes, default 100)
#   (b) the full tunnel set-up         (RUNS set-ups,   default 100)
# and writes
#   <TAG>_hs.csv        one row per handshake
#   <TAG>_tunnel.csv    one row per tunnel set-up
#   <TAG>_summary.csv   one row per combination (mean, median, sd, 95% CI, bytes)
# Options (environment): RUNS ALGS KEXES CERTS TAG PROVIDERS OPENSSL HYBRID_MODES TPM_CLIENT TPM_PCRS
# Routes, DNS and iptables are not touched (PQ_LOCAL_TEST=1).

set -u
# one local benchmark at a time: they share ports 44433/44434 and tun8/tun9
exec 9>/tmp/pq_local_bench.lock
flock -n 9 || { echo "another local_matrix.sh / local_test.sh is running - wait for it to finish"; exit 1; }
PY="${PY:-python3}"
RUNS="${RUNS:-100}"
ALGS="${ALGS:-rsa2048 ecdsa-p256 mldsa44 mldsa65}"
KEXES="${KEXES:-classical_kex hybrid_kex}"
CERTS="${CERTS:-certs/pq}"          # certificate folder (one sub-folder per algorithm)
TAG="${TAG:-matrix}"                # prefix of the output files
PROVIDERS="${PROVIDERS:-}"          # e.g. "default oqsprovider"
OPENSSL_BIN="${OPENSSL:-}"          # openssl command line used to create missing certificates
HYBRID_MODES="${HYBRID_MODES:-}"    # e.g. "classical both": ALGS are then hybrid sets like ecdsa-p256+mldsa65
TPM_CLIENT="${TPM_CLIENT:-}"        # 1: client PQ key sealed in the TPM (PQ_TPM_TCTI) + attestation required
TPM_PCRS="${TPM_PCRS:-sha256:7}"    # PCR policy of the sealed key ('' = none)
HS_PORT=44433
TUN_PORT=44434
export PQ_LOCAL_TEST=1

[ -f client/client_pq.py ] && [ -f pq_tls.py ] || { echo "run this from the tunnel's src/ directory"; exit 1; }
[ "$(id -u)" = "0" ] || { echo "run with sudo (TUN devices need root)"; exit 1; }
SRV=
cleanup() { [ -n "$SRV" ] && kill "$SRV" 2>/dev/null; wait 2>/dev/null; }
trap cleanup EXIT

PROV_ARGS=(); [ -n "$PROVIDERS" ] && PROV_ARGS=(--providers $PROVIDERS)
"$PY" pq_tls.py policy --out hybrid_kex.cnf --groups X25519MLKEM768 "${PROV_ARGS[@]}" >/dev/null
"$PY" pq_tls.py policy --out classical_kex.cnf --groups X25519 "${PROV_ARGS[@]}" >/dev/null
"$PY" -c "import ssl; print('python TLS library:', ssl.OPENSSL_VERSION)"
[ -n "$PROVIDERS" ] && echo "providers: $PROVIDERS"
# Run configs go to run/. The original server/config.py and client/config.py are not touched.
mkdir -p run
export PQ_SERVER_CONFIG="$PWD/run/server_config.py" PQ_CLIENT_CONFIG="$PWD/run/client_config.py"
STAMP="$(date +%Y%m%d_%H%M%S)"
for f in ${TAG}_hs.csv ${TAG}_tunnel.csv ${TAG}_summary.csv; do [ -f "$f" ] && mv "$f" "$f.$STAMP.bak"; done

write_configs() {  # alg [client pq key file]
  cat > "$PQ_SERVER_CONFIG" <<EOF
config = {
	"TUN_ADDRESS": "10.99.0.1",
	"TUN_NETMASK": "255.255.255.0",
	"LISTEN_ADDRESS": "127.0.0.1",
	"LISTEN_PORT": $TUN_PORT,
	"TUN_NAME": "tun8",
	"TUN_MTU": 1500,
	"BUFFER_SIZE": 1500,
	"CERTIFICATE_CHAIN": "./$CERTS/$1/server.pem",
	"PRIVATE_KEY": "./$CERTS/$1/server.key",
	"CA_CERTIFICATE": "./$CERTS/$1/ca.pem",
	"PQ_KEY": "./$CERTS/$1/server.pqkey",
	"AK_REGISTRY": "./$CERTS/$1/ak_registry.json",
	"SALT": "WH!{*ewP]x}0RHoP9k|nu_L(R9jm*/:i"
}
EOF
  cat > "$PQ_CLIENT_CONFIG" <<EOF
config = {
	"SERVER_IP": "127.0.0.1",
	"SERVER_PORT": $TUN_PORT,
	"USERNAME": "dmitriy",
	"PASSWORD": "test",
	"TUN_NAME": "tun9",
	"SERVER_HOSTNAME": "strangebit.com",
	"CA_CERTIFICATE": "./$CERTS/$1/ca.pem",
	"CLIENT_CERT": "./$CERTS/$1/client.pem",
	"CLIENT_KEY": "./$CERTS/$1/client.key",
	"PQ_KEY": "./$CERTS/$1/${2:-client.pqkey}",
	"TIMING_LOG": "${TAG}_tunnel.csv",
	"BUFFER_SIZE": 1500,
	"DEFAULT_GW": "127.0.0.1",
	"DNS_SERVER": "127.0.0.1"
}
EOF
}

wait_port() {  # port  -> 0 when something listens
  for _ in $(seq 1 50); do
    "$PY" -c "import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(0 if s.connect_ex(('127.0.0.1',$1))==0 else 1)" && return 0
    sleep 0.1
  done
  return 1
}

for ALG in $ALGS; do
  if [ ! -f "$CERTS/$ALG/server.pem" ] && [ "${ALG#*+}" != "$ALG" ]; then
    "$PY" hybrid_cert.py make --out "$CERTS" --classical "${ALG%%+*}" --pq "${ALG#*+}" \
        --server-name strangebit.com >/dev/null || { echo "could not create hybrid set $ALG"; continue; }
  fi
  if [ ! -f "$CERTS/$ALG/server.pem" ] && [ -n "$OPENSSL_BIN" ]; then
    OPENSSL_CONF="$PWD/hybrid_kex.cnf" OPENSSL="$OPENSSL_BIN" "$PY" gen_certs.py --out "$CERTS" \
        --server-name strangebit.com --algs "$ALG" || { echo "could not create certificates for $ALG"; continue; }
  fi
  if [ ! -f "$CERTS/$ALG/server.pem" ]; then
    echo "no certificates for $ALG under $CERTS/$ALG - skipping"; continue
  fi
  for KEX in $KEXES; do
  for MODE in ${HYBRID_MODES:-none}; do
    LABEL="${ALG}__${KEX}"; [ "$MODE" != "none" ] && LABEL="${LABEL}__${MODE}"
    TUNNEL_HYBRID=off; [ "$MODE" != "none" ] && [ "$MODE" != "classical" ] && TUNNEL_HYBRID="$MODE"
    USE_TPM=""; CLIENT_KEY=client.pqkey; ATT_SRV=off; ATT_CLI=""; HS_TPM_C=(); HS_TPM_S=()
    if [ -n "$TPM_CLIENT" ] && [ "$TUNNEL_HYBRID" != "off" ]; then
      USE_TPM=1; LABEL="${LABEL}__tpm"; CLIENT_KEY=client_tpm.pqkey; ATT_SRV=required; ATT_CLI=1
      if [ ! -f "$CERTS/$ALG/client_tpm.pqkey" ]; then
        cp "$CERTS/$ALG/client.pqkey" "$CERTS/$ALG/client_tpm_src.pqkey"
        "$PY" tpm_keystore.py protect --in "$CERTS/$ALG/client_tpm_src.pqkey" --out "$CERTS/$ALG/client_tpm.pqkey" \
            --pcrs "$TPM_PCRS" --with-ak || { echo "TPM protect failed (is PQ_TPM_TCTI set and the TPM up?)"; continue; }
        "$PY" tpm_keystore.py enroll --key "$CERTS/$ALG/client_tpm.pqkey" --registry "$CERTS/$ALG/ak_registry.json"
      fi
      HS_TPM_C=(--pqkey "$CERTS/$ALG/client_tpm.pqkey" --attest)
      HS_TPM_S=(--attest required --ak-registry "$CERTS/$ALG/ak_registry.json")
    fi
    printf '\n===== %s =====\n' "$LABEL"

    # (a) handshake only
    if [ "$MODE" = "none" ]; then
      OPENSSL_CONF="$PWD/$KEX.cnf" "$PY" -u hs_bench.py server --bind 127.0.0.1 --port $HS_PORT \
          --cert "$CERTS/$ALG/server.pem" --key "$CERTS/$ALG/server.key" --ca "$CERTS/$ALG/ca.pem" \
          > "hs_server_$LABEL.out" 2>&1 &
      SRV=$!
      sleep 1.2
      OPENSSL_CONF="$PWD/$KEX.cnf" "$PY" hs_bench.py client --host 127.0.0.1 --port $HS_PORT \
          --server-name strangebit.com --ca "$CERTS/$ALG/ca.pem" \
          --cert "$CERTS/$ALG/client.pem" --key "$CERTS/$ALG/client.key" \
          --runs "$RUNS" --label "$LABEL" --log ${TAG}_hs.csv | sed -n '2,3p;4p'
    else
      OPENSSL_CONF="$PWD/$KEX.cnf" "$PY" -u hybrid_tls.py server --bind 127.0.0.1 --port $HS_PORT \
          --dir "$CERTS/$ALG" --mode "$MODE" --policy strict "${HS_TPM_S[@]}" > "hs_server_$LABEL.out" 2>&1 &
      SRV=$!
      sleep 1.2
      OPENSSL_CONF="$PWD/$KEX.cnf" "$PY" hybrid_tls.py client --host 127.0.0.1 --port $HS_PORT \
          --dir "$CERTS/$ALG" --mode "$MODE" --policy strict --runs "$RUNS" --label "$LABEL" "${HS_TPM_C[@]}" \
          --log ${TAG}_hs.csv | sed -n '2,3p'
    fi
    kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; SRV=

    # (b) full tunnel set-up
    write_configs "$ALG" "$CLIENT_KEY"
    env OPENSSL_CONF="$PWD/$KEX.cnf" PQ_HYBRID_MODE="$TUNNEL_HYBRID" PQ_HYBRID_POLICY=strict PQ_ATTEST_POLICY="$ATT_SRV" \
        "$PY" -u server/server_pq.py > "tunnel_server_$LABEL.out" 2>&1 &
    SRV=$!
    sleep 2
    if ! kill -0 "$SRV" 2>/dev/null; then
      echo "tunnel server did not start for $LABEL:"; tail -5 "tunnel_server_$LABEL.out"; SRV=; continue
    fi
    for i in $(seq 1 $((RUNS + 3))); do
      [ "$i" -le 3 ] && L="warmup_$LABEL" || L="$LABEL"
      env OPENSSL_CONF="$PWD/$KEX.cnf" PQ_LABEL="$L" PQ_EXIT_AFTER_SETUP=1 \
          PQ_HYBRID_MODE="$TUNNEL_HYBRID" PQ_HYBRID_POLICY=strict PQ_ATTEST="$ATT_CLI" \
          timeout 60 "$PY" client/client_pq.py >/dev/null 2>>${TAG}_client_errors.log
      sleep 0.2
    done
    echo "tunnel set-ups done: $(grep -c ",$LABEL,1," ${TAG}_tunnel.csv)/$RUNS"
    kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; SRV=
    sleep 0.5
  done
  done
done

"$PY" - "$TAG" <<'EOF'
import csv, math, os, statistics, sys
TAG = sys.argv[1]

def stats(v):
    if not v:
        return dict(n=0, mean="", median="", sd="", ci_lo="", ci_hi="")
    m = statistics.mean(v)
    sd = statistics.stdev(v) if len(v) > 1 else 0.0
    h = 1.96 * sd / math.sqrt(len(v))
    f = lambda x: "%.3f" % x
    return dict(n=len(v), mean=f(m), median=f(statistics.median(v)), sd=f(sd), ci_lo=f(m - h), ci_hi=f(m + h))

hs = list(csv.DictReader(open(TAG + "_hs.csv"))) if os.path.exists(TAG + "_hs.csv") else []
tn = list(csv.DictReader(open(TAG + "_tunnel.csv"))) if os.path.exists(TAG + "_tunnel.csv") else []
labels = []
for r in hs + tn:
    if not r["label"].startswith("warmup_") and r["label"] not in labels:
        labels.append(r["label"])
out = []
for lab in labels:
    parts = lab.split("__")
    alg, kex, mode = parts[0], parts[1], "+".join(parts[2:])
    h = [r for r in hs if r["label"] == lab and r["ok"] == "1"]
    t = [r for r in tn if r["label"] == lab and r["ok"] == "1"]
    row = {"algorithm": alg, "key_exchange": "X25519MLKEM768" if kex == "hybrid_kex" else "X25519",
           "verification": mode,
           "hs_bytes_client_to_server": h[0]["bytes_out"] if h else "",
           "hs_bytes_server_to_client": h[0]["bytes_in"] if h else ""}
    hcol = "confirm_ms" if h and "confirm_ms" in h[0] else "total_ms"
    # tunnel_* = one fresh client process per set-up (cold start); hs = one warm process
    # tunnel_tpm_sign_path is the PQ signature step only (name kept for continuity)
    for name, rows, col in (("hs", h, hcol), ("tunnel_tls", t, "tls_ms"), ("tunnel_pq", t, "pq_ms"),
                            ("tunnel_total", t, "total_ms"), ("tunnel_unseal", t, "unseal_ms"),
                            ("tunnel_tpm_sign_path", t, "sign_ms"), ("tunnel_attest", t, "attest_ms"),
                            ("tunnel_tcp", t, "tcp_ms"), ("tunnel_auth", t, "auth_ms"),
                            ("tunnel_config", t, "config_ms"), ("tunnel_tpm_init", t, "tpm_init_ms"),
                            ("tunnel_tpm_load", t, "load_ms"), ("tunnel_tpm_session", t, "session_ms"),
                            ("tunnel_tpm_flush", t, "flush_ms"), ("tunnel_decrypt", t, "decrypt_ms"),
                            ("tunnel_wipe", t, "wipe_ms")):
        for k, v in stats([float(r[col]) for r in rows if r.get(col)]).items():
            row["%s_%s" % (name, k)] = v
    out.append(row)
if out:
    with open(TAG + "_summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0].keys()))
        w.writeheader()
        w.writerows(out)
    print("\n%-28s %-15s %7s %7s | %-26s | %-26s" % ("algorithm", "key exchange", "bytes>", "bytes<",
          "handshake ms mean (sd) n", "tunnel total ms mean (sd) n"))
    for r in out:
        print("%-28s %-15s %7s %7s | %8s (%6s) %-8s | %8s (%6s) %s" % (
            (r["algorithm"] + (" " + r["verification"] if r["verification"] else "")), r["key_exchange"], r["hs_bytes_client_to_server"], r["hs_bytes_server_to_client"],
            r["hs_mean"], r["hs_sd"], r["hs_n"], r["tunnel_total_mean"], r["tunnel_total_sd"], r["tunnel_total_n"]))
    print("\nwrote %s_summary.csv (plus %s_hs.csv and %s_tunnel.csv with every run)" % (TAG, TAG, TAG))
else:
    print("no results")
EOF
