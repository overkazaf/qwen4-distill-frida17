#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-host}"
OUT_DIR="$(cd "$(dirname "$0")" && pwd)/out/${MODE}"
SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "${OUT_DIR}"

if [[ "${MODE}" == "android" ]]; then
  : "${ANDROID_NDK_HOME:?请先导出 ANDROID_NDK_HOME，例如 export ANDROID_NDK_HOME=~/Library/Android/sdk/ndk/<ver>}"
  HOST_TAG="$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"
  CC="${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt/${HOST_TAG}/bin/aarch64-linux-android28-clang"
  if [[ ! -x "${CC}" ]]; then
    CC="$(find "${ANDROID_NDK_HOME}/toolchains/llvm/prebuilt" -name 'aarch64-linux-android28-clang' | head -n 1)"
  fi
  EXT="so"
  FLAGS="-shared -fPIC -O2"
else
  CC="${CC:-clang}"
  if [[ "$(uname -s)" == "Darwin" ]]; then
    EXT="dylib"
    FLAGS="-dynamiclib -fPIC -O2"
  else
    EXT="so"
    FLAGS="-shared -fPIC -O2"
  fi
fi

echo "[*] Compiler: ${CC} (${MODE})"
"${CC}" ${FLAGS} "${SRC_DIR}/01_antidbg_lab.c"     -o "${OUT_DIR}/libantidbg_lab.${EXT}"
"${CC}" ${FLAGS} "${SRC_DIR}/02_mem_payload_lab.c" -o "${OUT_DIR}/libmem_payload_lab.${EXT}"
"${CC}" ${FLAGS} "${SRC_DIR}/03_ctf_fla_mba_lab.c" -o "${OUT_DIR}/libctf_fla_mba_lab.${EXT}"

if [[ "${MODE}" == "host" ]]; then
  "${CC}" -O2 -DLAB_STANDALONE_MAIN "${SRC_DIR}/01_antidbg_lab.c"     -o "${OUT_DIR}/test_antidbg"
  "${CC}" -O2 -DLAB_STANDALONE_MAIN "${SRC_DIR}/02_mem_payload_lab.c" -o "${OUT_DIR}/test_mem_payload"
  "${CC}" -O2 -DLAB_STANDALONE_MAIN "${SRC_DIR}/03_ctf_fla_mba_lab.c" -o "${OUT_DIR}/test_ctf_fla_mba"
fi

echo "[+] Built artifacts in ${OUT_DIR}:"
ls -lh "${OUT_DIR}"
