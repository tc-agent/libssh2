#!/usr/bin/env bash
# Copyright (C) The libssh2 project and its contributors.
# SPDX-License-Identifier: BSD-3-Clause

set -eu

# This script is called by the oss-fuzz main project when compiling the fuzz
# targets. This script is regression tested by ci/ossfuzz.sh.

# Save off the current folder as the build root.
export BUILD_ROOT="$PWD"

echo "CC: ${CC:-}"
echo "CXX: ${CXX:-}"
echo "LIB_FUZZING_ENGINE: ${LIB_FUZZING_ENGINE:-}"
echo "CFLAGS: ${CFLAGS:-}"
echo "CXXFLAGS: ${CXXFLAGS:-}"
echo "OUT: ${OUT:-}"

MAKEFLAGS+="-j$(nproc)"
export MAKEFLAGS

# Install dependencies
apt-get -y install automake libtool libssl-dev zlib1g-dev

# Compile the fuzzer.
autoreconf -fi
./configure --disable-shared \
            --enable-ossfuzzers \
            --disable-examples-build \
            --enable-debug
make V=1

# Copy the fuzzers to the output directory.
cp -v tests/ossfuzz/ssh2_client_fuzzer "$OUT/"
cp -v tests/ossfuzz/ssh2_packet_fuzzer "$OUT/"

# Generate seed corpus for the packet fuzzer. The harness consumes a
# length-prefixed stream of SSH wire packets and rarely makes progress
# from random bytes alone, so we ship hand-crafted message templates
# covering the SSH_MSG_* handlers.
seed_dir=$(mktemp -d)
python3 tests/ossfuzz/gen_packet_seeds.py "$seed_dir"
(cd "$seed_dir" && zip -qr "$OUT/ssh2_packet_fuzzer_seed_corpus.zip" .)
rm -rf "$seed_dir"
