#!/usr/bin/env bash
# mayhem/build.sh — build SystemC (sanitized, static) + the datatype/TLM fuzz harnesses, and the
# upstream examples (normal flags) whose golden-log ctest suite mayhem/test.sh runs.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
TARGETS="fuzz_bigint_arith fuzz_int_string fuzz_fxval fuzz_bv_lv fuzz_istream fuzz_time fuzz_tlm_endian"

# 1) The library itself, instrumented: static, pthread coroutines (QuickThreads' hand-written asm is
#    sanitizer-hostile and the harnesses never start processes). Custom build type "Fuzz" so no
#    -O3/-DNDEBUG or plain -g (DWARF 5) from the Release/Debug presets is mixed in.
# SanCov on the library itself (SANITIZER_FLAGS carries no coverage flags), unconditionally.
FUZZ_COV="-fsanitize=fuzzer-no-link"
cmake -S . -B build-fuzz -G Ninja \
  -DCMAKE_BUILD_TYPE=Fuzz -DCMAKE_CXX_FLAGS_FUZZ="-O1" -DCMAKE_C_FLAGS_FUZZ="-O1" \
  -DCMAKE_CXX_FLAGS="$SANITIZER_FLAGS $FUZZ_COV $DEBUG_FLAGS" -DCMAKE_C_FLAGS="$SANITIZER_FLAGS $FUZZ_COV $DEBUG_FLAGS" \
  -DCMAKE_CXX_STANDARD=17 -DBUILD_SHARED_LIBS=OFF -DENABLE_PTHREADS=ON -DENABLE_EXAMPLES=OFF \
  -DENABLE_REGRESSION=OFF -DDISABLE_COPYRIGHT_MESSAGE=ON -DENABLE_ASSERTIONS=ON
cmake --build build-fuzz -j"$MAYHEM_JOBS" --target systemc
LIB=$(find build-fuzz -name 'libsystemc.a' | head -n1)
[ -n "$LIB" ] || { echo "libsystemc.a not found" >&2; exit 1; }

# 2) Harnesses: libFuzzer binary + run-once standalone reproducer each, LSan off.
OBJ=build-fuzz/mayhem-obj
mkdir -p "$OBJ"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o "$OBJ/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OBJ/standalone_main.o"
CXXF="-std=c++17 -O1 -DSC_INCLUDE_FX -Isrc -Imayhem/harnesses"
for t in $TARGETS; do
  EXTRA=""
  # tlm_endian_conv.h copies DATAWORD-sized units through uchar* at the transaction's byte offsets by
  # design (misaligned loads/stores, benign on the x86 hosts it targets); only that UBSan check is
  # relaxed, and only for the TLM harness TU, where those inline templates are instantiated.
  [ "$t" = fuzz_tlm_endian ] && EXTRA="-fno-sanitize=alignment"
  $CXX $SANITIZER_FLAGS $EXTRA $FUZZ_COV $DEBUG_FLAGS $CXXF -c "mayhem/harnesses/$t.cpp" -o "$OBJ/$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$OBJ/$t.o" "$OBJ/lsan_off.o" "$LIB" -lpthread -o "/mayhem/$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$OBJ/standalone_main.o" "$OBJ/$t.o" "$OBJ/lsan_off.o" "$LIB" -lpthread $FUZZ_COV -o "/mayhem/$t-standalone"
done

# 3) Upstream examples with NORMAL flags: ctest compares each one's output to its golden.log.
env -u CFLAGS -u CXXFLAGS -u LDFLAGS cmake -S . -B build-tests -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_STANDARD=17 -DBUILD_SHARED_LIBS=OFF \
  -DENABLE_EXAMPLES=ON -DDISABLE_COPYRIGHT_MESSAGE=ON \
  -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" \
  -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build build-tests -j"$MAYHEM_JOBS" --target all-examples
