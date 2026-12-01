#!/bin/bash
# setup_node.sh - give every testbed machine exactly the same PQ software as the measurement PC
# (Python 3.13.1 + OpenSSL 3.4.8 + oqs-provider 0.12.0 / liboqs 0.16.0, same pip packages).
#
# 1) Once, on the PC that already has the environment (CSL-Lab):
#      bash setup_node.sh export <conda binary> <env prefix> <out dir>
#    -> <out dir>/conda_explicit.txt, pip_freeze.txt, versions.txt   (copy this folder to each machine)
#
# 2) On every other machine (no sudo needed if gcc and git exist):
#      bash setup_node.sh install <spec dir> <install dir>
#    -> <install dir>/pq_env34 (the environment), <install dir>/miniforge (conda, only if none given)
#    Optional: CONDA=/path/to/bin/conda to use an existing conda instead of installing Miniforge.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

versions() {  # env prefix -> one line per component
  local E="$1"
  echo "python: $("$E/bin/python" -c 'import sys; print(sys.version.split()[0])')"
  echo "python ssl: $("$E/bin/python" -c 'import ssl; print(ssl.OPENSSL_VERSION)')"
  echo "openssl cli: $("$E/bin/openssl" version)"
  echo "oqsprovider: $("$E/bin/openssl" list -providers -provider oqsprovider -provider default 2>/dev/null \
        | grep -A2 -i oqsprovider | grep -i version | head -1 | xargs)"
  echo "cryptography: $("$E/bin/python" -c 'import cryptography; print(cryptography.__version__)')"
  echo "pytun: $("$E/bin/python" -c 'import pytun; print("ok")' 2>&1 | tail -1)"
}

case "${1:-}" in
export)
  CONDA="${2:?conda binary}"; ENV="${3:?env prefix}"; OUT="${4:?out dir}"
  mkdir -p "$OUT"
  "$CONDA" list -p "$ENV" --explicit > "$OUT/conda_explicit.txt"
  "$ENV/bin/python" -m pip list --format=freeze > "$OUT/pip_freeze.txt"
  versions "$ENV" > "$OUT/versions.txt"
  cat "$OUT/versions.txt"
  echo "wrote $OUT (copy this folder to every testbed machine)"
  ;;
install)
  SPEC="$(cd "${2:?spec dir}" && pwd)"; D="${3:?install dir}"
  mkdir -p "$D"; D="$(cd "$D" && pwd)"
  for t in gcc git make; do
    command -v $t >/dev/null || { echo "missing $t: run  sudo apt-get install -y build-essential git  and re-run"; exit 1; }
  done
  if [ -z "${CONDA:-}" ]; then
    CONDA="$D/miniforge/bin/conda"
    if [ ! -x "$CONDA" ]; then
      echo "== installing Miniforge into $D/miniforge"
      URL=https://github.com/conda-forge/miniforge/releases/latest/download/Miniforge3-Linux-x86_64.sh
      if command -v wget >/dev/null; then wget -q -O "$D/miniforge.sh" "$URL"; else curl -fsSL -o "$D/miniforge.sh" "$URL"; fi
      bash "$D/miniforge.sh" -b -p "$D/miniforge" > "$D/miniforge_install.log"
      rm -f "$D/miniforge.sh"
    fi
  fi
  ENV="$D/pq_env34"
  if [ ! -x "$ENV/bin/python" ]; then
    echo "== creating $ENV from the measurement PC's exact package list"
    "$CONDA" create -y -q -p "$ENV" --file "$SPEC/conda_explicit.txt" > "$D/env_create.log"
  fi
  echo "== pip packages"
  "$ENV/bin/python" -m pip install -q -r "$SPEC/pip_freeze.txt" > "$D/pip_install.log" 2>&1 \
    || { echo "pip install failed, see $D/pip_install.log"; tail -5 "$D/pip_install.log"; exit 1; }
  if [ ! -f "$ENV/lib/ossl-modules/oqsprovider.so" ]; then
    echo "== build tools (cmake, ninja) in a separate folder, so the environment stays identical"
    [ -x "$D/tools/bin/cmake" ] || "$CONDA" create -y -q -p "$D/tools" -c conda-forge --override-channels cmake ninja > "$D/tools_create.log"
    PATH="$D/tools/bin:$PATH" bash "$HERE/build_oqs.sh" "$ENV" "$D/oqs_build"
  fi
  echo "== check"
  versions "$ENV" | tee "$D/versions.txt"
  if diff -q <(grep -v '^pytun' "$SPEC/versions.txt") <(grep -v '^pytun' "$D/versions.txt") >/dev/null; then
    echo "SAME VERSIONS AS THE MEASUREMENT PC"
  else
    echo "VERSION MISMATCH:"; diff <(cat "$SPEC/versions.txt") <(cat "$D/versions.txt") || true; exit 1
  fi
  (cd "$HERE" && "$ENV/bin/python" -c "
import pyoqs
for a in ('mldsa65', 'falcon512', 'slh-dsa-sha2-128f'):
    s = pyoqs.Sig(a); pk, sk = s.keypair(); sig = s.sign(b'x', sk); assert s.verify(b'x', sig, pk)
print('PQ signatures OK (ML-DSA-65, Falcon-512, SLH-DSA-128f)')")
  echo "python for all scripts on this machine: $ENV/bin/python"
  ;;
*)
  sed -n 2,15p "$0"; exit 1 ;;
esac
