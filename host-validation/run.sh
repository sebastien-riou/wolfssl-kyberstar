#!/bin/bash
# Host validation of the part-5 chosen-ciphertext construction, against REAL wolfCrypt 5.9.4.
# Builds a host (x86) wolfCrypt with three debug hooks, then compiles and runs:
#   validate.c    -- proves the Decompress/Compress_1 construction is byte-exact and recovers s[0][j] for every
#                    oracle-readable coefficient (checked against the exact keygen truth); writes kat_s0.h.
#   part5_check.c -- replays the firmware's exact part-5 logic (reject-path anchors + recovery).
# The hooks are HOST-ONLY: the shipped firmware links unmodified wolfCrypt. See README.md.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"

TARBALL_NAME=wolfssl-5.9.4-stable.tar.gz
SRC="$HERE/wolfssl-host"
CC=${CC:-gcc}

# locate the release tarball (same one the firmware uses)
TARBALL=
for d in .. ../.. .; do
  if [ -f "$d/$TARBALL_NAME" ]; then TARBALL="$(cd "$d" && pwd)/$TARBALL_NAME"; break; fi
done
[ -n "$TARBALL" ] || { echo "ERROR: $TARBALL_NAME not found in .. ../.. or ."; exit 1; }
echo "using tarball: $TARBALL"

# fresh extract
rm -rf "$SRC"; mkdir -p "$SRC"
tar xzf "$TARBALL" -C "$SRC" --strip-components=1

# --- apply the three host-only hooks (string-anchored, so immune to line-number drift) ---
python3 - "$SRC" <<'PY'
import sys, os
src = sys.argv[1]
def patch(path, anchor, add_after=True, ins=None):
    p = os.path.join(src, path); s = open(p).read()
    assert s.count(anchor) == 1, f"{path}: anchor count {s.count(anchor)}"
    s = s.replace(anchor, (anchor + ins) if add_after else (ins + anchor), 1)
    open(p, "w").write(s)
# 1) decrypted message m' (ground truth)
patch("wolfcrypt/src/wc_mlkem.c",
      "        mlkem_to_msg(m, w);\n",
      ins="        { extern void poc_host_hook_msg(const unsigned char*); poc_host_hook_msg(m); }\n")
# 2) #zeros(u') before compress_10 (the device timing-oracle value)
patch("wolfcrypt/src/wc_mlkem_poly.c",
      ("static void mlkem_vec_compress_10_c(byte* r, sword16* v, unsigned int k)\n{\n"
       "    unsigned int i;\n    unsigned int j;\n\n    for (i = 0; i < k; i++) {\n"
       "        /* Reduce each coefficient to mod q. */\n        mlkem_csubq_c(v + i * MLKEM_N);\n"
       "        /* All values are now positive. */\n    }\n"),
      ins="    { extern void poc_host_hook_uzeros(const sword16*, unsigned int); poc_host_hook_uzeros(v, k); }\n")
# 3) true secret s (normal domain) at keygen, before NTT
patch("wolfcrypt/src/wc_mlkem.c",
      "        ret = mlkem_keygen_seeds(s, t, &key->prf, e, k, rho, sigma);\n",
      add_after=False,
      ins="        { extern void poc_host_hook_s(const sword16*, int); poc_host_hook_s(s, k); }\n")
print("hooks applied")
PY

# --- add the PoC public-key verifier poc_mlkem512_check_s (the same patch the attacker firmware's
#     wolfCrypt carries); lets validate.c self-test it here before it is trusted on-device ---
python3 "$HERE/../apply-verifier-patch.py" "$SRC"

# --- build host wolfCrypt (same ML-KEM config as the firmware; -DWOLFSSL_MLKEM_SMALL etc.) ---
cd "$SRC"
./autogen.sh >/dev/null 2>&1
./configure --enable-cryptonly --enable-mlkem=yes --enable-mldsa=no --disable-shared \
    --disable-crypttests --disable-examples --disable-benchmark \
    CFLAGS="-DWOLFSSL_MLKEM_SMALL -DWOLFSSL_MLKEM_MAKEKEY_SMALL_MEM -DWOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM -g -O2" \
    >/dev/null
make -j"$(nproc)" >/dev/null
LIB="$SRC/src/.libs/libwolfssl.a"
echo "built $LIB"

# --- compile and run the harnesses ---
cd "$HERE"
$CC -O2 -I "$SRC" validate.c     "$LIB" -o validate
$CC -O2 -I "$SRC" part5_check.c  "$LIB" -o part5_check
$CC -O2 -I "$SRC" full_recover.c "$LIB" -o full_recover

echo; echo "================ validate (construction + per-coefficient recovery) ================"
./validate
# keep the firmware's kat_s0.h in sync: warn if the freshly-generated table differs from the repo root copy
if [ -f ../kat_s0.h ] && ! diff -q kat_s0.h ../kat_s0.h >/dev/null 2>&1; then
  echo "NOTE: generated kat_s0.h differs from ../kat_s0.h -- copy it to the PoC root and rebuild the firmware."
fi
echo; echo "================ part5_check (firmware part-5 logic replica) ================"
./part5_check
echo; echo "================ full_recover (firmware part-6: whole key) ================"
./full_recover
