#!/usr/bin/env bash
# local_test.sh - run client and server on ONE PC to check that everything works.
#
# Run from the tunnel's src/ directory:
#     sudo PY=/path/to/python bash local_test.sh
#
# What it does (nothing outside this folder is changed, apart from two
# temporary TUN interfaces tun8/tun9 that disappear when the test ends):
#   1. checks the Python environment
#   2. creates certificates and policy files if they are missing
#   3. handshake-only benchmark on 127.0.0.1         (100 runs)
#   4. full tunnel set-up benchmark on 127.0.0.1     (20 runs)
#   5. three attacks that must be rejected
# In this mode routes, DNS and iptables are NOT touched (PQ_LOCAL_TEST=1).

set -u
# one local benchmark at a time: they share ports 44433/44434 and tun8/tun9
exec 9>/tmp/pq_local_bench.lock
flock -n 9 || { echo "another local_matrix.sh / local_test.sh is running - wait for it to finish"; exit 1; }
PY="${PY:-python3}"
ALG="${ALG:-mldsa44}"
HS_PORT=44433
TUN_PORT=44434
export PQ_LOCAL_TEST=1

[ -f client/client_pq.py ] && [ -f pq_tls.py ] || { echo "run this from the tunnel's src/ directory"; exit 1; }
[ "$(id -u)" = "0" ] || { echo "run with sudo (TUN devices need root)"; exit 1; }

step() { printf '\n========== %s ==========\n' "$1"; }
cleanup() { [ -n "${SRV:-}" ] && kill "$SRV" 2>/dev/null; wait 2>/dev/null; }
trap cleanup EXIT

step "1. environment"
"$PY" - <<'EOF' || exit 1
import ssl, sys
print("python ", sys.version.split()[0])
print("openssl", ssl.OPENSSL_VERSION)
ok = ssl.OPENSSL_VERSION_INFO >= (3, 5)
try:
    import pytun
    print("pytun   ok")
except ImportError:
    print("pytun   MISSING  -> run:  <python> -m pip install python-pytun"); ok = False
try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
    print("ML-DSA  ok (cryptography)")
except ImportError:
    print("ML-DSA  MISSING  -> run:  <python> -m pip install -U cryptography"); ok = False
if ssl.OPENSSL_VERSION_INFO < (3, 5):
    print("OpenSSL older than 3.5: this Python cannot do ML-DSA / X25519MLKEM768")
sys.exit(0 if ok else 1)
EOF

step "2. certificates, policies, local config"
[ -f "certs/pq/$ALG/server.pem" ] || "$PY" gen_certs.py --out certs/pq --server-name strangebit.com \
    --algs rsa2048 ecdsa-p256 mldsa44 mldsa65
[ -f "certs/other/$ALG/client.pem" ] || "$PY" gen_certs.py --out certs/other --server-name strangebit.com \
    --algs "$ALG" >/dev/null
"$PY" pq_tls.py policy --out hybrid_kex.cnf --groups X25519MLKEM768 >/dev/null
"$PY" pq_tls.py policy --out classical_kex.cnf --groups X25519 >/dev/null
# Run configs go to run/. The original server/config.py and client/config.py are not touched.
mkdir -p run
export PQ_SERVER_CONFIG="$PWD/run/server_config.py" PQ_CLIENT_CONFIG="$PWD/run/client_config.py"
cat > "$PQ_SERVER_CONFIG" <<EOF
config = {
	"TUN_ADDRESS": "10.99.0.1",
	"TUN_NETMASK": "255.255.255.0",
	"LISTEN_ADDRESS": "127.0.0.1",
	"LISTEN_PORT": $TUN_PORT,
	"TUN_NAME": "tun8",
	"TUN_MTU": 1500,
	"BUFFER_SIZE": 1500,
	"CERTIFICATE_CHAIN": "./certs/pq/$ALG/server.pem",
	"PRIVATE_KEY": "./certs/pq/$ALG/server.key",
	"CA_CERTIFICATE": "./certs/pq/$ALG/ca.pem",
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
	"CA_CERTIFICATE": "./certs/pq/$ALG/ca.pem",
	"CLIENT_CERT": "./certs/pq/$ALG/client.pem",
	"CLIENT_KEY": "./certs/pq/$ALG/client.key",
	"BUFFER_SIZE": 1500,
	"DEFAULT_GW": "127.0.0.1",
	"DNS_SERVER": "127.0.0.1"
}
EOF
echo "certificates: certs/pq/$ALG   (run configs in run/)"
for f in client_timing.csv server_events.csv hs_client_local.csv hs_server_local.csv; do
  [ -f "$f" ] && mv "$f" "$f.$(date +%H%M%S).bak"
done

step "3. handshake-only benchmark ($ALG, X25519MLKEM768, mutual auth, 100 runs)"
OPENSSL_CONF="$PWD/hybrid_kex.cnf" "$PY" hs_bench.py server --bind 127.0.0.1 --port $HS_PORT \
    --cert "certs/pq/$ALG/server.pem" --key "certs/pq/$ALG/server.key" --ca "certs/pq/$ALG/ca.pem" \
    --log hs_server_local.csv >/dev/null 2>&1 &
SRV=$!
sleep 1.5
OPENSSL_CONF="$PWD/hybrid_kex.cnf" "$PY" hs_bench.py client --host 127.0.0.1 --port $HS_PORT \
    --server-name strangebit.com --ca "certs/pq/$ALG/ca.pem" \
    --cert "certs/pq/$ALG/client.pem" --key "certs/pq/$ALG/client.key" \
    --runs 100 --label "${ALG}_hybridkex_local" --log hs_client_local.csv
HS_RC=$?
kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; SRV=

step "4. full tunnel set-up benchmark (20 runs)"
env OPENSSL_CONF="$PWD/hybrid_kex.cnf" "$PY" server/server_pq.py > server_local.out 2>&1 &
SRV=$!
sleep 2
if ! kill -0 "$SRV" 2>/dev/null; then
  echo "SERVER DID NOT START. Last lines of server_local.out:"; tail -15 server_local.out; exit 1
fi
PY="$PY" WARMUP=2 bash run_tunnel_bench.sh hybrid_kex.cnf "${ALG}_hybridkex_local" 20

step "5. attacks that must be rejected"
attempt() {  # name, policy, extra env...
  local name="$1" policy="$2"; shift 2
  env OPENSSL_CONF="$PWD/$policy" PQ_LABEL="neg_$name" PQ_EXIT_AFTER_SETUP=1 "$@" \
      timeout 20 "$PY" client/client_pq.py >/dev/null 2>&1
  sleep 0.5
}
attempt no_client_cert      hybrid_kex.cnf    PQ_NO_CLIENT_CERT=1
attempt foreign_client_cert hybrid_kex.cnf    PQ_CLIENT_CERT="./certs/other/$ALG/client.pem" PQ_CLIENT_KEY="./certs/other/$ALG/client.key"
attempt classical_only_kex  classical_kex.cnf PQ_X=1
attempt valid_after_attacks hybrid_kex.cnf    PQ_X=1
"$PY" - <<'EOF'
import csv
want = {"neg_no_client_cert": 0, "neg_foreign_client_cert": 0, "neg_classical_only_kex": 0, "neg_valid_after_attacks": 1}
rows = {r["label"]: r for r in csv.DictReader(open("client_timing.csv")) if r["label"].startswith("neg_")}
allok = True
for label, expect in want.items():
    r = rows.get(label)
    got = None if r is None else int(r["ok"])
    good = got == expect
    allok &= good
    print("%-4s %-26s expected %-8s got %-8s %s" % (
        "PASS" if good else "FAIL", label[4:], "accept" if expect else "reject",
        "no row" if got is None else ("accept" if got else "reject"), (r or {}).get("error", "")[:90]))
print("\nserver side (server_events.csv):")
for r in list(csv.DictReader(open("server_events.csv")))[-4:]:
    print("  %-9s %s" % (r["event"], r["reason"][:110]))
print("\nLOCAL TEST", "PASSED" if allok else "FAILED")
EOF
[ "$HS_RC" = "0" ] || echo "note: the handshake-only benchmark in step 3 had failures"
echo
echo "Files to send back: hs_client_local.csv  client_timing.csv  server_events.csv  server_local.out"
