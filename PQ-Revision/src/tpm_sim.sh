#!/usr/bin/env bash
# tpm_sim.sh - build (once) and start/stop two IBM TPM 2.0 simulators: device A and device B.
#
#   bash tpm_sim.sh start <work-dir>     # A on port 2321 (+2322), B on port 2331 (+2332)
#   bash tpm_sim.sh stop  <work-dir>
#
# TCTI strings afterwards:
#   device A: mssim:host=127.0.0.1,port=2321
#   device B: mssim:host=127.0.0.1,port=2331
# Needs: git, make, gcc, OpenSSL headers (sudo apt-get install libssl-dev).
set -euo pipefail
CMD="${1:?start|stop}"
WORK="${2:?work dir}"
mkdir -p "$WORK"
SIM="$WORK/ibmswtpm2/src/tpm_server"

if [ "$CMD" = "stop" ]; then
  for d in A B; do
    [ -f "$WORK/tpm_$d.pid" ] && kill "$(cat "$WORK/tpm_$d.pid")" 2>/dev/null && echo "stopped simulator $d"
    rm -f "$WORK/tpm_$d.pid"
  done
  exit 0
fi

if [ ! -x "$SIM" ] || ! grep -q PQ_NODELAY "$WORK/ibmswtpm2/src/TcpServerPosix.c" 2>/dev/null; then
  echo "== building the IBM TPM simulator (-O2, TCP_NODELAY + TCP_QUICKACK on its sockets)"
  [ -d "$WORK/ibmswtpm2" ] || git clone -q --depth 1 https://github.com/kgoldman/ibmswtpm2.git "$WORK/ibmswtpm2"
  # Stock build: every TPM command took ~88 ms (unoptimised build + TCP Nagle/delayed-ACK
  # stalls on the simulator socket; measured: both changes are needed to get ~0.1 ms for
  # TPM2_GetRandom). A real TPM has no TCP link, so these changes make the simulator
  # measure the TPM command processing rather than the socket.
  F="$WORK/ibmswtpm2/src/TcpServerPosix.c"
  if ! grep -q PQ_NODELAY "$F"; then
    sed -i 's|#include <arpa/inet.h>|#include <arpa/inet.h>\n#include <netinet/tcp.h> /* PQ_NODELAY */|' "$F"
    perl -0pi -e 's/(serverSocket = accept\([^;]*;)/$1\n\t    { int pq_one = 1; if (serverSocket >= 0) setsockopt(serverSocket, IPPROTO_TCP, TCP_NODELAY, \&pq_one, sizeof(pq_one)); } \/\* PQ_NODELAY \*\//g' "$F"
    # and acknowledge every read at once (TCP_QUICKACK is not sticky on Linux)
    perl -0pi -e 's/(\n\s*res = read\(s, buffer\+numGot, NumBytes-numGot\);)/\n\t    { int pq_q = 1; setsockopt(s, IPPROTO_TCP, TCP_QUICKACK, \&pq_q, sizeof(pq_q)); } \/\* PQ_NODELAY \*\/$1/' "$F"
    # the stock makefile builds without optimisation (-O0): use -O2
    sed -i 's/-O0/-O2/' "$WORK/ibmswtpm2/src/makefile"
    make -C "$WORK/ibmswtpm2/src" clean > /dev/null 2>&1 || true
  fi
  make -C "$WORK/ibmswtpm2/src" -j"$(nproc)" > "$WORK/ibmswtpm2_build.log" 2>&1 \
    || { echo "build failed - see $WORK/ibmswtpm2_build.log (is libssl-dev installed?)"; exit 1; }
fi

start_one() {  # name port
  local dir="$WORK/tpm_$1"
  mkdir -p "$dir"
  if [ -f "$WORK/tpm_$1.pid" ] && kill -0 "$(cat "$WORK/tpm_$1.pid")" 2>/dev/null; then
    echo "simulator $1 already running (port $2)"; return
  fi
  ( cd "$dir" && nohup "$SIM" -port "$2" > "$dir/tpm_server.log" 2>&1 & echo $! > "$WORK/tpm_$1.pid" )
  sleep 1
  kill -0 "$(cat "$WORK/tpm_$1.pid")" 2>/dev/null || { echo "simulator $1 did not start:"; tail "$dir/tpm_server.log"; exit 1; }
  echo "simulator $1 running: mssim:host=127.0.0.1,port=$2   (state in $dir)"
}
start_one A 2321
start_one B 2331
