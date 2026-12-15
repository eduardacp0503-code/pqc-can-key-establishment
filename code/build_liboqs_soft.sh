#!/bin/bash
# build_liboqs_soft.sh — rebuild liboqs with -mgeneral-regs-only (soft-FPU)
# and produce a sig_bench_soft binary linked against it.
#
# Rationale: Falcon relies on floating-point arithmetic (Fast Fourier Sampling
# during keygen and sign). On an FPU-less ECU (Cortex-M, AURIX TC3xx), those
# FP ops fall back to software emulation via libgcc. This script simulates
# that scenario on the A53 by forbidding gcc from emitting NEON/FP
# instructions in liboqs. All FP math is then lowered to soft-float helpers.
#
# Side effect: ML-KEM's SIMD-accelerated path is also disabled, so ML-KEM
# will be marginally slower too. That's a useful bonus data point ("NEON
# does help ML-KEM"), but the primary target is Falcon.
#
# Prereqs on the board:
#   - liboqs source tree (usually at ~/liboqs or /root/liboqs)
#   - sig_bench.c in the current working directory
#   - cmake, make, gcc, OpenSSL headers already installed
#
# Usage:
#   sudo ./build_liboqs_soft.sh
#
# Output:
#   /opt/liboqs-soft/{lib,include}/  — the soft-FPU library
#   ./sig_bench_soft                 — new binary in current dir

set -e

# 1. Locate liboqs source
LIBOQS_SRC=""
for candidate in \
    "$HOME/liboqs" \
    "/root/liboqs" \
    "/usr/local/src/liboqs" \
    "/opt/liboqs-src"
do
    if [ -f "$candidate/CMakeLists.txt" ]; then
        LIBOQS_SRC="$candidate"
        break
    fi
done

if [ -z "$LIBOQS_SRC" ]; then
    echo "ERROR: liboqs source not found in standard locations."
    echo "Searched:"
    echo "  ~/liboqs, /root/liboqs, /usr/local/src/liboqs, /opt/liboqs-src"
    echo ""
    echo "Set LIBOQS_SRC manually and re-run:"
    echo "  LIBOQS_SRC=/path/to/liboqs sudo -E ./build_liboqs_soft.sh"
    exit 1
fi

echo "=== liboqs source: $LIBOQS_SRC ==="

BUILD_DIR="$LIBOQS_SRC/build_soft"
INSTALL_DIR="/opt/liboqs-soft"

# 2. Rebuild liboqs with soft-FPU flag
echo "=== Rebuilding liboqs with -mgeneral-regs-only ==="
rm -rf "$BUILD_DIR"
mkdir "$BUILD_DIR"
cd "$BUILD_DIR"

cmake "$LIBOQS_SRC" \
    -DCMAKE_INSTALL_PREFIX="$INSTALL_DIR" \
    -DCMAKE_C_FLAGS="-mgeneral-regs-only -O2" \
    -DCMAKE_BUILD_TYPE=Release \
    -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_USE_OPENSSL=ON

make -j"$(nproc)"

echo "=== Installing to $INSTALL_DIR ==="
mkdir -p "$INSTALL_DIR"
make install

# 3. Compile sig_bench_soft
cd - >/dev/null 2>&1 || true

if [ ! -f sig_bench.c ]; then
    # Try the standard project dir
    if [ -f /root/pqc-handshake/sig_bench.c ]; then
        cd /root/pqc-handshake
    else
        echo "ERROR: sig_bench.c not in current dir or /root/pqc-handshake"
        exit 1
    fi
fi

echo "=== Compiling sig_bench_soft ==="
gcc -O2 -mgeneral-regs-only -o sig_bench_soft sig_bench.c \
    -I"$INSTALL_DIR/include" \
    -L"$INSTALL_DIR/lib" \
    -Wl,-rpath,"$INSTALL_DIR/lib" \
    -loqs -lcrypto -lm

echo ""
echo "=== Done ==="
echo "  Soft-FPU liboqs:   $INSTALL_DIR"
echo "  Soft-FPU binary:   $(pwd)/sig_bench_soft"
echo ""
echo "Sanity check (5 trials Falcon-512, soft-FPU):"
taskset -c 0 ./sig_bench_soft Falcon-512 5 2>&1 | head -15
echo ""
echo "Now run: ./sweep_sig_fpu.sh 20"