#!/usr/bin/env bash
# build_oqs.sh - build liboqs + oqs-provider against a conda environment's OpenSSL
# and install oqsprovider.so into that environment.
#
# Usage:
#   bash build_oqs.sh <conda-env-prefix> <work-dir>
# Example:
#   bash build_oqs.sh $HOME/pq_env $HOME/oqs_build
#
# Needs: git, cmake >= 3.18, ninja, gcc. No sudo.
set -euo pipefail
ENV="${1:?conda env prefix}"
WORK="${2:?work dir}"
LIBOQS_TAG="${LIBOQS_TAG:-0.16.0}"
PROV_TAG="${PROV_TAG:-0.12.0}"

[ -f "$ENV/include/openssl/opensslv.h" ] || { echo "no OpenSSL headers in $ENV/include"; exit 1; }
mkdir -p "$WORK"
cd "$WORK"

[ -d liboqs ] || git clone -q --depth 1 --branch "$LIBOQS_TAG" https://github.com/open-quantum-safe/liboqs.git
[ -d oqs-provider ] || git clone -q --depth 1 --branch "$PROV_TAG" https://github.com/open-quantum-safe/oqs-provider.git

echo "== building liboqs $LIBOQS_TAG (standardized algorithms only)"
cmake -S liboqs -B liboqs/build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$WORK/liboqs-install" \
  -DBUILD_SHARED_LIBS=OFF \
  -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ALGS_ENABLED=STD \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_DIST_BUILD=ON > liboqs-cmake.log
ninja -C liboqs/build install > liboqs-build.log

echo "== building shared liboqs into $ENV/lib (used by hybrid_cert.py and the TPM key store)"
cmake -S liboqs -B liboqs/build-shared -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$ENV" \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ALGS_ENABLED=STD \
  -DOQS_USE_OPENSSL=OFF \
  -DOQS_DIST_BUILD=ON > liboqs-shared-cmake.log
ninja -C liboqs/build-shared install > liboqs-shared-build.log

echo "== building oqs-provider $PROV_TAG against $("$ENV/bin/openssl" version 2>/dev/null || echo "$ENV")"
cmake -S oqs-provider -B oqs-provider/build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR="$ENV" \
  -Dliboqs_DIR="$WORK/liboqs-install/lib/cmake/liboqs" \
  -DOQS_PROVIDER_BUILD_STATIC=OFF \
  -DBUILD_TESTING=OFF > provider-cmake.log
ninja -C oqs-provider/build > provider-build.log

MOD="$(find oqs-provider/build -name 'oqsprovider.so' | head -1)"
[ -n "$MOD" ] || { echo "oqsprovider.so was not produced; see $WORK/provider-build.log"; exit 1; }
mkdir -p "$ENV/lib/ossl-modules"
cp "$MOD" "$ENV/lib/ossl-modules/oqsprovider.so"
echo "installed $ENV/lib/ossl-modules/oqsprovider.so"
