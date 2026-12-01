#!/bin/bash
# Tunnel data-path check: real IPv4/UDP packets client -> tunnel -> server TUN -> echo -> back,
# over three back-to-back sessions (checks that each new session gets its own traffic).
# Run from the tunnel's src/ directory, as root:
#   sudo env PY=<python> PROVIDERS="default oqsprovider" bash datapath_check.sh <cert set> [off|both]
set -u
PY="${PY:-python3}"
SET="${1:-certs/hybrid/rsa2048+slh-dsa-sha2-128f}"
MODE="${2:-both}"
PROVIDERS="${PROVIDERS:-}"
[ -f server/server_pq.py ] && [ -f datapath_test.py ] || { echo "run this from the tunnel's src/ directory"; exit 1; }
[ "$(id -u)" = "0" ] || { echo "run with sudo (TUN device needs root)"; exit 1; }
[ -f "$SET/server.pem" ] || { echo "no certificate set at $SET"; exit 1; }
exec 9>/tmp/pq_local_bench.lock
flock -n 9 || { echo "another local_matrix.sh / local_test.sh is running - wait for it to finish"; exit 1; }

PROV_ARGS=(); [ -n "$PROVIDERS" ] && PROV_ARGS=(--providers $PROVIDERS)
"$PY" pq_tls.py policy --out hybrid_kex.cnf --groups X25519MLKEM768 "${PROV_ARGS[@]}" >/dev/null
CFG=/tmp/pq_datapath_server_config.py
cat > "$CFG" <<EOF
config = {
	"TUN_ADDRESS": "10.99.0.1",
	"TUN_NETMASK": "255.255.255.0",
	"LISTEN_ADDRESS": "127.0.0.1",
	"LISTEN_PORT": 44434,
	"TUN_NAME": "tun8",
	"TUN_MTU": 1500,
	"BUFFER_SIZE": 1500,
	"CERTIFICATE_CHAIN": "./$SET/server.pem",
	"PRIVATE_KEY": "./$SET/server.key",
	"CA_CERTIFICATE": "./$SET/ca.pem",
	"PQ_KEY": "./$SET/server.pqkey",
	"SALT": "WH!{*ewP]x}0RHoP9k|nu_L(R9jm*/:i"
}
EOF
env OPENSSL_CONF="$PWD/hybrid_kex.cnf" PQ_CONFIG="$CFG" PQ_LOCAL_TEST=1 PQ_HYBRID_MODE="$MODE" PQ_HYBRID_POLICY=strict \
    "$PY" -u server/server_pq.py > datapath_server.out 2>&1 &
SRV=$!
trap 'kill $SRV 2>/dev/null; wait $SRV 2>/dev/null' EXIT
sleep 2
kill -0 $SRV 2>/dev/null || { echo "server did not start:"; tail -5 datapath_server.out; exit 1; }
OPENSSL_CONF="$PWD/hybrid_kex.cnf" "$PY" datapath_test.py "$SET" 44434 10.99.0.1 "$MODE"
