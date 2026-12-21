# PoC: secret-dependent `UMULL` timing in wolfSSL ML-KEM compression (Cortex-M3)

Accompanies the wolfSSL vulnerability report (`report-for-wolfssl.md`, section 7). It demonstrates, on
a **NUCLEO-F207ZG** board (STM32F207ZG, Cortex-M3), that the `UMULL` wolfCrypt emits for the ML-KEM ciphertext
compression (`TO_COMP_WORD_10` in `wolfcrypt/src/wc_mlkem_poly.c`) takes a different number of cycles depending on the
coefficient being compressed, which during decapsulation is a secret-dependent value.

## What it measures

Over the ST-LINK virtual COM port it prints six parts, timed with the DWT cycle counter:

1. **The instruction, as compiled.** 16 back-to-back `umull lo, hi, v, 0x680bb000` (the exact instruction and
   constant GCC emits for the compression) for every coefficient value `v` in `[0, 3328]`.
   Expected: **3 cycles for v = 0, 4 cycles for every v in [1, 3328]**.
2. **wolfCrypt's compression macro, verbatim.** `TO_COMP_WORD_10`, copied unchanged from `wc_mlkem_poly.c`, compiled
   for cortex-m3 at `-Os`, compressing a 256-coefficient polynomial with a chosen number of zero coefficients.
   Expected: the time **drops by ~1 cycle per zero coefficient** (an all-zero polynomial is ~256 cycles faster than
   an all-non-zero one).
3. **The real library.** A known-answer ML-KEM-512 keygen / encapsulate / decapsulate with the linked wolfCrypt
   5.9.4, verifying the shared secret against an embedded vector. This proves the library builds and runs, and forces
   the production compression code into the ELF so static analysis can confirm it is the code measured in part 1.
4. **The whole decapsulation, timed.** With a fixed ML-KEM-512 key, `wc_MlKemKey_Decapsulate` is timed end to end
   with the DWT cycle counter. **4a:** the same ciphertext decapsulated 8× gives an identical cycle count (zero
   jitter), so a 1-cycle difference is resolvable against the ~10^6-cycle total; it is timed on a fresh heap and
   again after `PART4_WARMUP` warm-up cycles, so the small allocator-state baseline shift is measured rather than a
   surprise. **4b:** over many distinct valid ciphertexts the whole-decapsulation count steps down from a slow
   baseline (`u'` with no zero coefficient), 1 cycle per zero coefficient of the re-encrypted `u'`. Tunable via
   `PART4_NCT` / `PART4_NRUNS` / `PART4_WARMUP` in `poc.c`.
5. **One private-key coefficient recovered from the timing alone.** The firmware generates an ML-KEM-512 key and,
   **without ever reading the private key**, recovers one coefficient `s[0][j]` using only the whole-decapsulation
   timing of chosen ciphertexts (the standard ML-KEM chosen-ciphertext / plaintext-checking construction, read
   through the part-4 leak). Two `β=0` anchors calibrate the two decap times; a `(v,β)` sweep then reads the target
   message bit from timing, and a hypothesis test over the 7 possible values recovers the coefficient, verified
   against its true value in `kat_s0.h`. The target index is set in `poc.c`.
6. **The whole private key recovered from the timing alone.** Extends part 5 to all 512 coefficients of
   `s = (s[0], s[1])` with a monomial shift (`u = β·X^t`) that maps every coefficient onto one calibrated message
   bit. ~6144 decapsulations (a few minutes at 16 MHz); verified against `kat_s0.h`. Recovers 512/512 on-device
   (also validated on host, `host-validation/full_recover.c`). A short warm-up before calibration absorbs the
   one-time matrix-A generation cost paid by a fresh key's first decapsulation. Set `PART6_FULL_KEY` to 0 in
   `poc.c` to skip this long run.

On this core a full `wc_MlKemKey_Decapsulate` (~10^6 cycles, SHA3-dominated) has no data-dependent control flow but
the compression, and the PoC takes no interrupts, so the 0–3-cycle leak is reproducible rather than lost in the
total — part 4a measures the reproducibility, part 4b the input dependence, part 5 recovers one key coefficient, and
part 6 the whole key. Parts 1 and 2 isolate the mechanism; the static check below ties the measured instruction to
the shipped binary.

## Build and run

Requires `arm-none-eabi-gcc` (tested with the xPack GCC 14.2.1) on `PATH`, autoconf/automake/libtool (for wolfSSL's
`autogen.sh`), and STMicroelectronics' STM32CubeProgrammer (`STM32_Programmer_CLI` on `PATH`) for flashing. Place the
wolfSSL release tarball `wolfssl-5.9.4-stable.tar.gz` next to this PoC (or in the parent directory).

```
./setup     # extracts the tarball and cross-builds wolfCrypt 5.9.4 for cortex-m3 into ./wolfssl-build
make        # links the PoC against ./wolfssl-build, produces poc-mlkem-umull-m3.elf / .bin
./flash     # flashes a connected NUCLEO-F207ZG over ST-LINK and starts it
```

`./setup` configures wolfCrypt exactly as the report's section 2 describes (ML-KEM enabled, small-memory ML-KEM,
everything else off, hardening on). To link against a wolfCrypt built elsewhere instead, skip `./setup` and pass
`make WOLFSSL_BUILD=/path/to/build` (a directory with `lib/libwolfssl.a` and `include/`).

### Original vs patched wolfCrypt (verify the fix)

The same firmware runs against either the original or a **patched** wolfCrypt (the Section-12 fix applied to the
compression macros), so you can see the attack succeed and then see it defeated:

```
# original (leak present) -- the attack recovers the key
./setup && make && ./flash

# patched (Section-12 fix) -- the attack detects no leak and stops
./setup patched && make WOLFSSL_BUILD=wolfssl-build-patched && ./flash
```

`./setup patched` builds into `./wolfssl-build-patched` (the original `./wolfssl-build` is left intact). Against the
patched build, **part 4** reports that all ciphertexts decapsulate in the *same* number of cycles (constant-time),
and **parts 5 and 6 stop immediately** with "ATTACK DOES NOT WORK on this build" instead of recovering the key.
(`make clean` when switching builds if in doubt.)

Open the ST-LINK virtual COM port at **115200 8N1** to see the output. The board runs at its **120 MHz** maximum
(PLL from the 8 MHz ST-LINK MCO); `make CToggle=1` falls back to the reset-default 16 MHz HSI. The reported counts
are core cycles and do not depend on the clock, so the leak and the key recovery are identical either way — 120 MHz
only makes the many-decapsulation runs (parts 4b/5/6) ~7.5x faster, and the whole-decap *absolute* baseline differs
from a 16 MHz run (flash wait states). Part 4a re-checks that the decap is still cycle-exact (jitter 0) at 120 MHz;
if your board shows jitter there, rebuild with `make CToggle=1`. `make distclean` removes the build and the
extracted wolfSSL tree.

Expected output (cycle counts are for 16 instructions; ~16 per `umull`, plus/minus the measurement overhead):

```
1. instruction  umull lo, hi, v, 0x680bb000  (16 per measurement):
   v = 0      : 48 cycles for 16  (3.00 each)
   v in 1..3328: min 64, max 64 cycles for 16  (4.00 each)
   => UMULL time variation confirmed, every non zero input takes the same larger time
2. Copy of original wolfCrypt TO_COMP_WORD_10 over 256 coefficients, by number of zero coefficients:
   ...  256 zeros ~256 cycles faster than 0 zeros ...
3. wolfCrypt 5.9.4 ML-KEM-512 known-answer check (proves the library runs):
   shared secret matches the known-answer value: yes
4. whole wc_MlKemKey_Decapsulate timing (fixed ML-KEM-512 key):
   4a same ciphertext x8: fresh-heap min N (jitter 0), after 16 warm-ups min N (jitter 0)  (ss ok)
   4b distribution over 128 valid ciphertexts; slow baseline = u' with no zero coeff:
      N cycles (baseline, 0 zero coeffs in u'): ~109 ciphertexts
      N cycles (1 faster, ~1 zero coeffs in u'): ~18 ciphertexts
5. on-device single-coefficient key recovery from the decapsulation timing oracle:
   target s[0][99]; timing anchors: decap(m0)=N, decap(m1)=N cycles (gap 1)
   recovered s[0][99] = -3 from timing alone (unique argmax, margin 5)
   true      s[0][99] = -3 (independent, from the fixed test key)
   => KEY COEFFICIENT RECOVERED from the compression timing side channel, no key access
6. FULL ML-KEM-512 private-key recovery from the decapsulation timing oracle (both s[0] and s[1]):
   message bit i0=2; anchors decap(m0)=1168226, decap(m1)=1168227 cycles (gap 1); 12 queries/coefficient
   recovered 512/512 private-key coefficients correctly from timing alone (6144 decapsulations)
   recovered key s = s[0] || s[1]:  1 2 0 -1 0 0 1 -1 2 -1 ... (512 coefficients) ...
   => ENTIRE ML-KEM-512 PRIVATE KEY RECOVERED from the compression timing side channel, no key access
```

(Part-4 counts are whole-decapsulation cycles, so the absolute numbers are large and board-specific; the point is
jitter 0 in 4a and the 1-cycle-per-zero-coefficient steps in 4b. The fresh-vs-steady comparison in 4a is a check for
a heap-allocation-state baseline shift; it measures 0, so there is no such offset.)

(The exact part-2 figures depend on the compiler; the point is that more zeros means fewer cycles.)

## Static tie-in to the shipped code

Run the included operand checker on the PoC's own ELF:

```
python3 check_wolfssl_mlkem_umull.py poc-mlkem-umull-m3.elf
```

It reports the ML-KEM compression `umull` of the linked wolfCrypt — 17 for this build (`--enable-mlkem=yes` builds
all three parameter sets): 16 in `mlkem_vec_compress_10_c` (the ML-KEM-512/768 `u`-compression, unrolled) and 1 in
`mlkemkey_encapsulate` (the ML-KEM-1024 `compress_11`, inlined; same `0x680bb000` constant, since
`MLKEM_V53 << 11 == MLKEM_V54 << 10`). Each has second operand the literal `0x680bb000` and first operand a signed
16-bit coefficient from an `ldrsh` — the exact instruction measured in part 1. The checker also flags 1 `umull` in
`compress256` (the PoC's own part-2 copy of the macro) and 16 in `time_umull.constprop.0` (**this PoC's own part-1
measurement harness**); neither is wolfCrypt, and both are expected. (`compress_4`/`compress_5` use 32-bit
multiplies, so they do not appear.)

## Files

- `poc.c` — the six parts (three timing measurements, the whole-decap timing, and the single- and full-key recovery).
- `bsp.c` — register-level clock/UART/DWT and a printf retarget (no HAL).
- `kat.h` — the embedded ML-KEM-512 known-answer vector (seeds and shared secret).
- `kat_s0.h` — the true secret `s = s[0]||s[1]` (512 coefficients) of the fixed test key (computed independently on
  host), used by parts 5 and 6 only to verify the oracle-recovered key.
- `host-validation/` — host harnesses proving the recovery construction against real wolfCrypt (supporting evidence;
  the firmware links unmodified wolfCrypt).
- `startup_stm32f207xx.s`, `STM32F207XX_FLASH.ld` — standard ST startup and linker script for the STM32F207.
- `Makefile`, `setup` (build wolfCrypt from the release tarball), `flash` (flash and start via STM32CubeProgrammer).
- `poc-mlkem-umull-m3.elf` — the exact firmware the captured output was taken from, included so the run can be
  replayed and the operand checker re-run against the same binary.
