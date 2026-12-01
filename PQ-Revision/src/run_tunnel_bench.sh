#!/usr/bin/env bash
# run_tunnel_bench.sh - bring the tunnel up N times and log every run.
# Run on the CLIENT machine, from the tunnel's src/ directory, while
# server_pq.py is running on the server machine with the same policy file.
#
# Usage:
#   sudo PY=/path/to/python bash run_tunnel_bench.sh <policy.cnf> <label> [runs]
# Example:
#   sudo PY=$C/python bash run_tunnel_bench.sh hybrid_kex.cnf mldsa44_hybridkex 100
#
# Output: client_timing.csv gets one row per run with
#   tcp_ms, tls_ms, auth_ms, config_ms, total_ms and the error text on failure.

set -u
POLICY="${1:?policy file}"
LABEL="${2:?label}"
RUNS="${3:-100}"
WARMUP="${WARMUP:-3}"
PY="${PY:-python3}"

[ -f "$POLICY" ] || { echo "policy file $POLICY not found"; exit 1; }
[ -f client/client_pq.py ] || { echo "run this from the tunnel's src/ directory"; exit 1; }

run_once() {
  env OPENSSL_CONF="$PWD/$POLICY" PQ_LABEL="$1" PQ_EXIT_AFTER_SETUP=1 \
      timeout 30 "$PY" client/client_pq.py >/dev/null 2>>client_errors.log
}

for i in $(seq 1 "$WARMUP"); do run_once "warmup_$LABEL"; sleep 0.5; done
for i in $(seq 1 "$RUNS"); do
  run_once "$LABEL"
  printf '\r%s: run %d/%d' "$LABEL" "$i" "$RUNS"
  sleep 0.5
done
echo
"$PY" - "$LABEL" <<'EOF'
import csv, math, statistics, sys
label = sys.argv[1]
rows = [r for r in csv.DictReader(open("client_timing.csv")) if r["label"] == label]
ok = [r for r in rows if r["ok"] == "1"]
print("%s: %d/%d successful" % (label, len(ok), len(rows)))
for col in ("tcp_ms", "tls_ms", "auth_ms", "config_ms", "total_ms"):
    v = [float(r[col]) for r in ok if r[col]]
    if len(v) > 1:
        m, sd = statistics.mean(v), statistics.stdev(v)
        h = 1.96 * sd / math.sqrt(len(v))
        print("  %-10s mean=%8.2f  median=%8.2f  sd=%7.2f  95%%CI=[%.2f, %.2f]" % (
            col, m, statistics.median(v), sd, m - h, m + h))
EOF
