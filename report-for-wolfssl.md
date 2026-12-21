# wolfSSL Vulnerability Report

Filled from `SECURITY-REPORT-TEMPLATE.md` (last updated 2026-04-22). 

---

## 1. Reporter Information

**Name or handle:** Sebastien Riou
**Organization (if any):** PQShield SAS
**Contact email:** sebastien.riou@pqshield.com
**Preferred credit text:** "Sebastien Riou, PQShield"

**Discovery method:** manual source and disassembly review, confirmed by on-device cycle-count measurement. The
multiply instructions of the ML-KEM code were inventoried in the linked firmware with a small static-analysis script
(`check_wolfssl_mlkem_umull.py`, included), and their timing was measured on an STM32F207 (Cortex-M3) with the DWT
cycle counter. Found while building a cross-library PQC benchmark.

**Prior reports:** not previously reported to wolfSSL. 
No prior CVE or ticket.

---

## 2. Affected Components

**Product:** wolfCrypt.

**Versions tested:** 5.9.4. The affected expression (`TO_COMP_WORD_10` / `TO_COMP_WORD_11` in
`wolfcrypt/src/wc_mlkem_poly.c`) is long-standing and traces back to the original Kyber implementation (Section 8).
All line numbers in this report are for the 5.9.4 release (`wolfssl-5.9.4-stable.tar.gz`).

**Build configuration:** reachable in a **default build** on an affected target. ML-KEM is enabled by default when
SHAKE128/256 and SHA3 are enabled and FIPS is off or FIPS >= v7 (`configure.ac`). The timing dependence is specific
to:

- **Target:** a Cortex-M3, or any ARMv7-M core **without the DSP extension** (`__ARM_FEATURE_DSP` undefined). On
  Cortex-M4/M7/M33 (DSP present) the same `UMULL` is single-cycle, so those cores are not affected. Verified on an
  STM32F207 (M3, affected) and an STM32U5 / STM32H563 (M33, not affected).
- **Compiler:** GCC (tested 14.2.1, xPack `arm-none-eabi`), `-Os` and `-O2`. Any compiler that targets ARMv7-M must
  split the 64x64-bit multiply and will use `UMULL` for the low partial product; only GCC was checked.
- **Compression path:** the default one, selected when `WORD64_AVAILABLE` is defined and `CONV_WITH_DIV` is not. (With
  `CONV_WITH_DIV`, or without a 64-bit type, the compression instead divides by q — a different, division-based
  variant of the same KyberSlash family, not measured here.)

---

## 3. Defect Location

**Source file:** `wolfcrypt/src/wc_mlkem_poly.c`.

**Function name:** `mlkem_vec_compress_10_c` and `mlkem_vec_compress_11_c`, through the macros `TO_COMP_WORD_10`
and `TO_COMP_WORD_11`.

**Line numbers** (5.9.4 release):

- `TO_COMP_WORD_10` defined at `wc_mlkem_poly.c:5820`, `TO_COMP_WORD_11` at `:5837` (the `WORD64_AVAILABLE`,
  non-`CONV_WITH_DIV` branch).
- `mlkem_vec_compress_10_c` at `:5855`; the 16 `UMULL` sites it expands to are at `:5908`–`:5923`.
- `mlkem_vec_compress_11_c` at `:5996`; its `UMULL` sites at `:6018` (small) and `:6035`–`:6042` (unrolled).

**Defect type and technical description:** timing side channel (CWE-208, Observable Timing Discrepancy).
`TO_COMP_WORD_10` computes `(coefficient * (MLKEM_V54 << 10) + round) >> 54` in 64-bit arithmetic;
`TO_COMP_WORD_11` is the same with `(MLKEM_V53 << 11)` and `>> 53`, and since `MLKEM_V53` is `MLKEM_V54 / 2` the
64-bit multiplier, and so the `UMULL` constant below, is identical. On ARMv7-M without the DSP
extension, GCC compiles the low 32x32→64 partial product to `UMULL Rlo, Rhi, coeff, 0x680bb000`. The Cortex-M3
multiplier terminates early on zero operand halves, so this `UMULL` takes 3 cycles when the coefficient is 0 and 4
cycles for every coefficient in [1, 3328]. The compression therefore runs 1 cycle faster for each zero
coefficient of the polynomial being compressed. It should take data-independent time. The coefficient is a
secret-dependent value during decapsulation (Section 4), so its timing is observable and secret-dependent.

---

## 4. Reachability from a wolfSSL Integration

**Documented integration:** the TLS 1.3 handshake, client side. A TLS 1.3 client offering an ML-KEM (or ML-KEM
hybrid) key share runs ML-KEM decapsulation on the server's key-share bytes when it parses the ServerHello.
Decapsulation re-encrypts the decrypted message, and that re-encryption compresses the vector `u'`, whose
coefficients depend on the client's secret key and on the server-supplied ciphertext — reaching the defective
compression.

**Byte-flow trace** (file:line in the 5.9.4 release; after the entry point, each line is the call site inside the
previous function):

> Server-supplied ServerHello bytes enter at `DoTls13ServerHello` (defined at `src/tls13.c:5583`) →
> `TLSX_Parse` (called at `src/tls13.c:5958`) →
> `TLSX_KeyShare_Parse` (called as `KS_PARSE` at `src/tls.c:19310`) →
> `TLSX_KeyShare_Process` (called at `src/tls.c:10932`) →
> `TLSX_KeyShare_ProcessPqcClient` (called at `src/tls.c:10678`) →
> `TLSX_KeyShare_ProcessPqcClient_ex` (called at `src/tls.c:10377`) →
> `wc_MlKemKey_Decapsulate` (called at `src/tls.c:10344`) →
> `mlkemkey_encapsulate`, the re-encryption (called at `wolfcrypt/src/wc_mlkem.c:2129`, after
> `mlkemkey_decapsulate` at `:2116` has decrypted the message) →
> `mlkem_vec_compress_10` (called at `wc_mlkem.c:1397`) →
> `mlkem_vec_compress_10_c` (called at `wolfcrypt/src/wc_mlkem_poly.c:5983`) →
> defective `UMULL` from `TO_COMP_WORD_10` at `wc_mlkem_poly.c:5908`.

**Scope note — the relevant integration is the direct wolfCrypt API, not TLS.** The TLS 1.3 trace above establishes
that attacker-controlled bytes reach the compression through a documented path. But in TLS the client's ML-KEM key is
**generated fresh for each handshake** (`wc_MlKemKey_MakeKey`, called at `src/tls.c:9144` in
`TLSX_KeyShare_GenPqcKeyClient`), so a TLS attacker gets at most one decapsulation per key — not the repeated queries
a chosen-ciphertext attack needs.

The attacker model in Section 5 is instead the **direct wolfCrypt integration**: an application that keeps a
long-lived ML-KEM decapsulation key and calls `wc_MlKemKey_Decapsulate` on externally supplied ciphertexts. This is a
common embedded pattern — e.g. an MCU acting as a key-holding co-processor that receives a ciphertext over a transport
such as SPI and decapsulates it on the spot. The same `wc_MlKemKey_Decapsulate` entry point and the same compression
code are used; only the surrounding key lifetime differs. Section 10 assesses severity for that integration.

---

## 5. Attacker Model

**Attacker position:** software running on the **host that drives the key-holding co-processor**, with no access to
the private key itself. Concretely: an MCU (or secure element) stores a long-lived ML-KEM decapsulation key and
exposes a "decapsulate this ciphertext" service over a local transport such as SPI; the host application supplies the
ciphertext and reads back the result and the response latency. The attacker is code on that host — a compromised or
malicious application, or an untrusted process that is permitted to call the decapsulation service but is not trusted
with the key. Timing is measured in software (the host's own timer counting the co-processor's response time); no
probing, power, or EM measurement is involved, so this is **not** a physical-access or physical-side-channel attack.

**Prerequisites:**

- the target runs wolfCrypt ML-KEM on a Cortex-M3 (or other no-DSP ARMv7-M), built as in Section 2;
- the target keeps a **static ML-KEM decapsulation key** across many operations, and decapsulates ciphertexts chosen
  by the host (the direct-API integration of Section 4, not ephemeral TLS);
- the attacker can issue decapsulation requests and time each response. Because the measured operation is
  deterministic for a fixed key and ciphertext (Section 7, part 4a: zero jitter on this core), resolution to the
  single cycle is obtained by repeating a request and taking the minimum; this removes any drift between the host's
  clock and the co-processor's. No shared clock is required.

The attacker does **not** already hold the key, and code-execution on the host does not by itself grant the key: the
whole point of the co-processor split is that the host can request operations without reading the key material. The
timing channel is what converts that request capability into key exposure.

**New capability gained:** the decapsulation latency reveals the number of zero coefficients of the re-encrypted
`u'`, which is a deterministic function of the decrypted message and the public key. This upgrades the service from
an opaque KEM oracle (which returns only a shared secret / failure) into a **plaintext-checking oracle**: for a
chosen ciphertext the attacker computes, offline from the public key, the `u'` — and hence the zero count — that each
candidate decrypted message would produce, and the measured latency tells which candidate actually occurred. A
single query thus answers one secret-dependent question with certainty. This is exactly the oracle that
chosen-ciphertext key-recovery attacks against ML-KEM/Kyber consume (the KyberSlash family, and plaintext-checking
oracle attacks such as Ravi et al., TCHES 2020, and Ueno et al., "Curse of Re-encryption", TCHES 2022). Before: the
attacker has only pass/fail. After: a per-query plaintext-checking oracle.

**Realistic deployment context:** an embedded device (industrial, automotive, IoT, medical) where a Cortex-M3-class
MCU or secure co-processor holds a long-term ML-KEM decapsulation key and answers decapsulation requests from a
less-trusted host over SPI or a similar local bus — a standard "keep the key off the application processor" design.

---

## 6. Security Impact

**Primary security property impacted:**

- [x] **Confidentiality of secret material** — a timing side channel yielding a plaintext-checking oracle on
  secret-key-dependent values, the oracle consumed by ML-KEM chosen-ciphertext key-recovery attacks.

**Justification:** the defective `UMULL` runs during decapsulation on `u'`, which depends on the private key and on
the attacker's ciphertext (Section 4). Its timing leaks the zero-coefficient count of `u'`; because the attacker can
compute that count offline for any candidate decrypted message, the latency becomes a plaintext-checking oracle
(Section 5), the signal that KyberSlash-family and plaintext-checking-oracle attacks aggregate into full private-key
recovery. The per-query signal is small (0–3 cycles for a random ML-KEM-512 ciphertext, from on average ~0.15 zero
coefficients per compression, and larger for ciphertexts the attacker crafts to drive `u'` toward many zeros), but
it is **resolvable end to end** on this core: for a fixed key and ciphertext the decapsulation has no data-dependent
timing but the compression, so the minimum over a few repeats recovers the exact cycle floor — cycle-exact at 16 MHz
(zero wait-states), and robust to the ~6-cycle jitter at the 120 MHz maximum, where the upward jitter is removed by
the minimum (Section 7, part 4). We **demonstrate** the chosen-ciphertext key recovery: part 5 of the PoC recovers a
real private-key coefficient of a freshly generated ML-KEM-512 key from the decapsulation timing alone, and part 6
recovers the **entire** private key — all 512 coefficients of `s[0]` and `s[1]` — by the same construction with a
monomial shift. Both run on-device (part 6 recovers 512/512), reading only timing: no key access, no modification of
wolfCrypt. The confidentiality impact is therefore a demonstrated disclosure of the full
private key, not only an analytically clear one.

---

## 7. Working Proof-of-Concept

A standalone bare-metal project for the ST **NUCLEO-F207ZG** board (STM32F207ZG, Cortex-M3) is included (this
repository: `poc.c`, `bsp.c`, `setup`, `Makefile`, `flash`, `check_wolfssl_mlkem_umull.py`, and the captured
`poc-mlkem-umull-m3.elf`). It links against an unmodified wolfCrypt 5.9.4 and prints its measurements over the
ST-LINK virtual COM port. See `README.md` for exact build, flash and serial steps. The chosen-ciphertext
construction behind part 5 is independently validated against real wolfCrypt on a host build under
`host-validation/` (supporting evidence; the firmware itself links unmodified wolfCrypt).

**Toolchain versions** (the exact tools used to build the PoC, flash it, and analyze the ELF):

- **Compiler and binutils:** xPack GNU Arm Embedded GCC 14.2.1 20241119 (`arm-none-eabi-gcc`) with binutils
  2.43.1.20241119 — `arm-none-eabi-objcopy`/`-size` for the build, and `arm-none-eabi-objdump`/`addr2line` for the
  operand checker. The PoC application is compiled at `-Os`; wolfCrypt is built at the `configure` default `-O2`.
- **wolfCrypt 5.9.4 `configure`:** GNU autoconf 2.71, automake 1.16.5, libtool 2.4.7 (for the stable tarball's
  `autogen.sh`).
- **Operand checker (`check_wolfssl_mlkem_umull.py`):** Python 3.12.3, standard library only.
- **Flashing:** STMicroelectronics STM32CubeProgrammer CLI (`STM32_Programmer_CLI`) — loads the firmware only, not
  part of the measurement.

It demonstrates the **concrete observable effect** — input-dependent timing of the compression multiply, and the
private key recovered from it — in six parts:

1. **The instruction, as wolfCrypt compiles it.** 16 back-to-back `UMULL lo, hi, v, 0x680bb000` (the exact
   instruction and constant GCC emits for `TO_COMP_WORD_10`), timed with the DWT cycle counter for every coefficient
   value v in [0, 3328]. Expected output: **3 cycles per `UMULL` for v = 0, 4 cycles for every v in [1, 3328]**.
2. **The compression macro, verbatim from wolfCrypt's source.** The `TO_COMP_WORD_10` expression copied verbatim
   from `wc_mlkem_poly.c` (only the type names are changed, to `sword16_t` / `word64_t`), compiled for cortex-m3
   at `-Os`, timed compressing a 256-coefficient polynomial. Expected output: the time **decreases by ~1 cycle for
   each coefficient set to 0**, e.g. an all-zero polynomial is ~256 cycles faster than an all-nonzero one.
3. **Tie to the shipped library.** The project links real wolfCrypt 5.9.4 and calls `wc_MlKemKey_Decapsulate`
   (proving the library builds and runs and the symbol is the production one). The included
   `check_wolfssl_mlkem_umull.py`, run on the linked ELF, proves every compression `UMULL` in the shipped binary has
   exactly the operands measured in part 1 (second operand the literal `0x680bb000`, first operand a signed 16-bit
   coefficient from an `ldrsh`).
4. **The whole `wc_MlKemKey_Decapsulate`, timed end to end.** With a fixed ML-KEM-512 key, the production
   decapsulation is timed with the DWT cycle counter (the *minimum* over a few repeats) over many valid ciphertexts.
   **4a:** the same ciphertext decapsulated 8×; at 120 MHz the per-decap time jitters a few cycles (flash
   wait-states / ART cache), upward, so the minimum lands on the exact cycle floor and a 1-cycle difference in that
   floor is resolvable against the ~10^6-cycle total (at 16 MHz, `make CToggle=1`, the decap is cycle-exact, jitter
   0). It is also timed on a fresh heap and after `PART4_WARMUP` warm-up cycles, as a check for an allocation-state
   baseline shift (the decapsulation `malloc`/`free`s inside the timed region); the measured gap is 0. **4b:** across
   distinct ciphertexts the whole-decapsulation floor moves in 1-cycle steps from a slow baseline (the `u'` with no
   zero coefficient); each zero coefficient of `u'` makes it exactly 1 cycle faster. Expected: in 4b most ciphertexts
   at the baseline and a ~14% minority 1 cycle faster (the ones whose `u'` has a zero coefficient; expected zero
   count ≈ 512/q ≈ 0.15 for ML-KEM-512). Tunable via `PART4_NCT` / `PART4_NRUNS` / `PART4_WARMUP` in `poc.c`.
5. **A secret key coefficient recovered on-device, from the timing oracle alone.** The firmware generates an
   ML-KEM-512 key and, **without ever reading the private key**, recovers one private-key coefficient `s[0][j]` using
   only the whole-decapsulation timing of chosen ciphertexts. It uses the standard ML-KEM chosen-ciphertext
   construction read through this leak: a crafted `c = (c1, c2)` whose sparse `u` (one `Decompress_10` codeword `β`
   at poly 0 / coeff 0) and `v` pin every decrypted message bit to 0 except target bit `j`, whose value is
   `Compress_1(Decompress_4(e) − β·s[0][j])`. The crafted ciphertext implicit-rejects, but decapsulation
   re-encrypts the decrypted message first, and part 4's timing leak reveals which of the two candidate messages was
   decrypted — hence the message bit. Two `β = 0` anchors (known messages, reject path) calibrate the two decap
   times; sweeping `(e, β)` and hypothesis-testing over the seven possible coefficient values recovers `s[0][j]`.
   The result is verified against the coefficient's true value (`kat_s0.h`, computed independently for the fixed test
   key). This part does **not** read the key, use any wolfCrypt internals, or modify the library; it is pure
   chosen-ciphertext + timing. Tunable via the target index in `poc.c`.
6. **The whole private key recovered on-device, from the timing alone.** Part 6 extends part 5 to all **512**
   coefficients of `s = (s[0], s[1])`. A monomial shift — crafting `u = β·X^t` (one `Decompress_10` codeword at
   poly `p`, coefficient `t`) — uses the negacyclic ring product (`X^256 = −1`, sign known) to map any secret
   coefficient `s[p][j]` onto one fixed, well-separated message bit `i0`, so a single calibrated message pair reads
   the entire key. For each coefficient, a small `(e, β)` grid (12 chosen ciphertexts) and the hypothesis test
   recover the value; the full key is checked against `kat_s0.h`. It runs 6144 chosen ciphertexts, each decapsulated
   `PART6_NRUNS` times (min, default 3 → 18432 decaps, a few minutes), and again reads only timing — no key access,
   no library modification. **Recovered 512/512 on-device** (output below; also validated on host,
   `host-validation/full_recover.c`); set `PART6_FULL_KEY` to 0 in `poc.c` to skip the long run.

**What this PoC shows.** On this core a full `wc_MlKemKey_Decapsulate` has no data-dependent control flow but the
compression and takes no interrupts, so the compression's 0–3-cycle leak is **not** lost in the ~10^6-cycle total.
The capture below is at the chip's 120 MHz maximum (PLL from the ST-LINK 8 MHz clock); there the per-decap time is
not perfectly cycle-exact (part 4a: ~6-cycle jitter from flash wait-states / the ART cache), but the oracle reads the
**minimum over a few repeats**, which recovers the exact cycle floor — so the 1-cycle leak is still resolvable, and
part 4b measures the input dependence cleanly. (At 16 MHz with zero wait states the decap is cycle-exact, jitter 0 —
`make CToggle=1` builds that configuration — but the attack works either way.) Parts 5 and 6 then
close the loop end to end — part 5 recovers a real private-key coefficient and part 6 recovers the **entire** private
key, from that timing alone, with no access to the key and no library modification. Both are confirmed on-device
below: part 5 recovers `s[0][99]`, and part 6 recovers all 512 coefficients of `s[0]` and `s[1]`, 512/512.

Actual UART output captured on the NUCLEO-F207ZG at 120 MHz:
````
==== wolfSSL ML-KEM compression UMULL timing PoC (Cortex-M3) ====
linked wolfCrypt build: wolfssl-build  (part 4 below says whether it is leaky or constant-time)

1. instruction  umull lo, hi, v, 0x680bb000  (16 per measurement):
   v = 0      : 49 cycles for 16  (3.06 each)
   v in 1..3328: min 65, max 65 cycles for 16  (4.06 each)
   => UMULL time variation confirmed, every non zero input takes the same larger time

2. Copy of original wolfCrypt TO_COMP_WORD_10 over 256 coefficients, by number of zero coefficients:
     0 zeros: 5642 cycles  (0 vs all-non-zero)
     1 zeros: 5641 cycles  (-1 vs all-non-zero)
    64 zeros: 5578 cycles  (-64 vs all-non-zero)
   128 zeros: 5514 cycles  (-128 vs all-non-zero)
   256 zeros: 5386 cycles  (-256 vs all-non-zero)
   => the compression gets faster as coefficients become zero (~1 cycle per zero)

3. wolfCrypt 5.9.4 ML-KEM-512 known-answer check (proves the library runs):
   shared secret matches the known-answer value: yes
   => the compression measured above is the code this build runs in decapsulation

4. whole wc_MlKemKey_Decapsulate timing (fixed ML-KEM-512 key):
   4a same ciphertext x8: fresh-heap min 1171041 (jitter 11), after 16 warm-ups min 1171041 (jitter 6)  (ss ok)
      => jitter 6 cycles (flash wait-state / ART nondeterminism, e.g. at 120 MHz): not cycle-exact per
         decap, but the oracle below uses decap_min (minimum over repeats), which recovers the exact
         cycle floor -- so the 1-cycle leak is still resolvable (4b and parts 5/6 confirm)
      => fresh/steady gap 0 cycle(s): a check for a heap-allocation-state baseline shift, not a secret-dependent term
   4b distribution over 128 valid ciphertexts (shared-secret mismatches: 0); slow baseline = u' with no zero coeff:
      1171042 cycles (baseline, 0 zero coeffs in u'): 109 ciphertexts
      1171041 cycles (1 faster, ~1 zero coeffs in u'): 18 ciphertexts
      1171040 cycles (2 faster, ~2 zero coeffs in u'): 1 ciphertexts
      => each zero coefficient of the re-encrypted u' makes the whole decapsulation exactly 1 cycle faster

5. on-device single-coefficient key recovery from the decapsulation timing oracle:
   target s[0][99]; timing anchors: decap(m0)=1171041, decap(m1)=1171042 cycles (gap 1)
   hypothesis scores (s:matches of 65): -3:65 -2:60 -1:56 +0:44 +1:44 +2:39 +3:35
   recovered s[0][99] = -3 from timing alone (unique argmax, margin 5)
   true      s[0][99] = -3 (independent, from the fixed test key)
   => KEY COEFFICIENT RECOVERED from the compression timing side channel, no key access

6. FULL ML-KEM-512 private-key recovery from the decapsulation timing oracle (both s[0] and s[1]):
   message bit i0=2; anchors decap(m0)=1171041, decap(m1)=1171042 cycles (gap 1); 12 queries/coefficient
   recovered 512/512 private-key coefficients correctly from timing alone (6144 chosen ciphertexts x 3 reps = 18432 decaps)
   recovered key s = s[0] || s[1]:
     1  2  0 -1  0  0  1 -1  2 -1 -1  0 -1  1 -2  0 -1  1 -2  0 -1  1  0 -1  2 -1 -1  2  0  1 -1  0 
     1 -1  2 -2  1  0 -1  2  0 -1  1 -2  2  1  1  0  0  2  2 -1 -1  1 -1 -1  0  0 -1  0 -2  0 -1  2 
    -1  0 -2  1  0 -1  2 -2  1  0 -2  1  0 -1 -1  0  1  0  0  0 -1  0  1  1 -1  2  0  0 -1  0 -1 -1 
     1  2  0 -3  1  1  0  0  0  0  0  1  0  0 -2  2  0 -1 -3  0  0 -1  3  0 -1  1 -1  1  1 -1 -1  0 
     0 -1 -1 -1  1  0  1 -1  1  0  0  0  0 -2 -1  0 -1  1  0  0 -1 -1  2 -1 -1  0  0  1 -1 -1  1  1 
     1  1 -1  0 -1 -1 -1  0  0 -3 -2  1  1  2 -2 -1  0  0 -2  1  2  2  0  1  0  2  3  1 -1  0  0  0 
     2  0  2  1 -1  1 -2  1  0  0  1 -1 -2 -2  2  1  0  0 -1  1  0  0  0  3 -2 -1 -2 -1  0 -1  0  0 
     0 -1  0  1  0  0 -1  2  0  0  0 -1 -2 -1  0 -1 -1 -2  1  0 -3  1  0  1  2 -1 -1  1  2  1 -1  1 
     0  1  1 -1  0 -2  1  1  0  1  1  1  1  0  0  0  1 -1  2 -1  2  1  1  1  0 -1  1  0 -1  0 -2 -1 
     1  0 -1  1  0 -2  1  1 -1  0 -1  0  1  0  2  1 -1  1  0  2 -3  0  1 -1 -1  1 -1 -1 -1  0  2  0 
     1 -1 -1  1  0  1 -1  0 -1  1 -1  1 -2  0  1  2  2  1  0  0  0  0 -1  0 -1  0  0  1 -1  0  1  0 
     0  1  1  0  1  1  1  0  1 -1  0  2  1  0  1  2  0  0  1  0 -1  1  1  1  1 -1 -1  1  1 -1 -1  1 
     1  0  1  1 -1  0  0 -1 -1  2  0  2  1  1  2  0 -1 -1  1 -2 -1 -1  1  2  3 -1 -1  0 -1  0  0  3 
    -1  0 -1  0  0 -2 -3  0 -2  0 -2  2  0  0  1  0 -2 -1 -1  2 -3  1  2 -2  0  0  2  0  0  3  2 -2 
     0  0  0  0 -1  1 -1 -1  0  0 -1  0  2  0  1 -1  0 -2  0  0  0  0  0  1 -1  0  0 -1  2  0  1 -2 
     2  2  0  1 -1  1 -1  0  2 -2  0 -1  0  0  1  2  2  0 -1 -2  0  0  1  0  0 -1 -2 -1 -1  0  0  0 
   => ENTIRE ML-KEM-512 PRIVATE KEY RECOVERED from the compression timing side channel, no key access

==== done ====
````

**Reading the part-4 numbers.** Each value in 4b is the *minimum* whole-decap time over a few repeats, which removes
the ~6-cycle flash/ART jitter (part 4a) and recovers the exact cycle floor. The baseline floor (1171042 cycles, 109
of 128 ciphertexts) is `u'` with **no** zero coefficient; each zero coefficient makes the whole decapsulation exactly
1 cycle faster — 18 ciphertexts one cycle faster (1 zero coefficient) and 1 ciphertext two faster (2 zero
coefficients). The empirical mean of 20/128 ≈ 0.156 zero coefficients per decapsulation matches the expected
512/q ≈ 0.154 (512 compressed coefficients for ML-KEM-512, each zero with probability 1/q), confirming the
compression `UMULL` is the sole data-dependent term in the whole operation.

**On jitter and the minimum.** At 120 MHz the decap runs through 3 flash wait-states and the ART cache, so an
individual decap is not cycle-exact (part 4a: ~6–11-cycle jitter); the jitter is upward (cache/refill stalls add
cycles), so the minimum over a few repeats lands on the exact cycle floor, and that floor carries the 1-cycle leak.
This is why 4b is clean and parts 5/6 recover the key. (At 16 MHz with zero wait-states, `make CToggle=1`, the decap
is cycle-exact and a single measurement suffices.) The attack therefore does **not** require a cycle-exact clock — it
tolerates jitter many times larger than the signal, by minimising over repeats.

**No heap-allocation offset.** `wc_MlKemKey_Decapsulate` performs `malloc`/`free` inside the timed region, so we
checked whether allocation state shifts the baseline: 4a times the same ciphertext on the heap as part 4 starts and
again after 16 encapsulate/decapsulate warm-up cycles. The gap is **0 cycles** — the whole-decapsulation floor is
stable regardless of allocation history, and the only secret-dependent variation is the 1-cycle-per-zero signal.

**On the absolute baseline.** Only within-build differences are meaningful; the absolute cycle count is a property of
this particular binary and clock. Cortex-M3 fetch timing depends on each 32-bit Thumb-2 instruction's address mod 4
(a word-straddling instruction costs an extra fetch cycle, chiefly at branch targets and loop tops), and the flash
wait-states at 120 MHz add to it, so a different link or clock moves the absolute baseline for an identical
instruction sequence. None of this affects the 1-cycle-per-zero signal, which is the `UMULL`'s data-dependent latency
(alignment- and clock-independent). The exact ELF these figures were captured from is included, so the output can be
replayed and any build-dependent difference in the absolute counts analyzed.

**Reading the part-5 numbers.** The two anchors — `decap(m0)=1171041`, `decap(m1)=1171042` (each a minimum over
repeats) — are the whole-decap floors when the crafted ciphertext decrypts to `m0` (all-zero message, its `u'` has
one zero coefficient, so 1 cycle faster) versus `m1` (`u'` has none); the 1-cycle gap is read directly. Across the 65
chosen ciphertexts, the only hypothesis that predicts the observed timing at every point is `s[0][99] = −3` (65/65
matches, next-best 60 — a margin of 5), and it equals the key's true coefficient. The recovery used only the public
key and the decap timing; it never read the secret. This is a direct on-device demonstration that the timing side
channel yields private-key material, not an analytic argument.

**Reading the part-6 numbers.** Part 6 reuses the same 1-cycle oracle (anchors `decap(m0)=1171041`,
`decap(m1)=1171042`) for a single calibrated message bit `i0=2`, and recovers every coefficient by shifting it onto
that bit: 512/512, the whole private key, from timing alone. It uses the minimum over 3 repeats per chosen ciphertext
(18432 decaps total) so the 120 MHz jitter does not perturb the 1-cycle reads. One further on-device subtlety the PoC
handles: the first decapsulation of a freshly generated key pays a one-time ~158k-cycle cost (matrix A is generated
and cached into the key on first use), so part 6 performs a few warm-up decapsulations before calibrating — otherwise
the `m0` anchor alone would be measured cold and the calibration would be off by that cost. This is not a
secret-dependent term (it is paid once, independent of the ciphertext); the per-ciphertext signal remains the 1-cycle
compression leak.

---

## 8. Related Work Check

Reviewed `git log` and `git grep` over `wolfcrypt/src/wc_mlkem_poly.c` and the `TO_COMP_WORD_10` / `TO_COMP_WORD_11`
macros on a development tree containing 5.9.4 plus later master commits, and compared the compression code with the
5.9.4 release source, where it is identical (terms: `compress`, `TO_COMP_WORD`, `umull`, `timing`, `constant`,
`KyberSlash`). The recent commits touching `mlkem_vec_compress_10_c` (`1d264ccc5` "mask WOLFSSL_MLKEM_SMALL
compress_10 pack with WC_OCTET for CHAR_BIT != 8", `097ddc19d` "Use alignment-safe writes in ML-KEM
mlkem_vec_compress_10_c") concern byte packing and alignment on exotic targets, not the multiply timing; both are
included in 5.9.4. The macro's arithmetic is unchanged since the original Kyber implementation (`25b2c664f`,
2024-03-12, "Kyber: Implementation in wolfSSL"); the only later edit, `3b4e51c15` "ML-KEM Wconversion fixes", added
explicit `(word64)` and `(sword16)` casts without changing the computed value.
No open or merged work addresses the Cortex-M3 `UMULL` timing of this compression.

**Novelty relative to any related work:** this is a timing side channel in the compression multiply on no-DSP
ARMv7-M, distinct from the packing/alignment fixes above and from the division-based KyberSlash variants (which
wolfCrypt avoids in the default 64-bit path).

---

## 9. Caller API Usage

**No.** Triggering the defect requires only documented API use: `wc_MlKemKey_Decapsulate` (directly, or through the
TLS 1.3 stack) with a private key, on attacker-chosen ciphertexts. No undocumented options or call sequences.

---

## 10. Severity Self-Assessment

**Reporter-proposed severity:** Medium.

**CVSS 3.1 vector string:** `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` (base 5.5).

**Justification:** in the co-processor integration of Sections 4–5 the attacker is code on the host that drives the
decapsulation service, reaching it over a local bus rather than the network (AV:L) and holding a request capability
that is deliberately *not* key access (PR:L). The attacker chooses and repeats the ciphertexts and takes the minimum
over a few repeats (which recovers the exact cycle floor), so no uncontrolled conditions are needed (AC:L). The leak
is a plaintext-checking oracle on the private key, resolvable end to end (Section 7, part 4); part 5
**demonstrates** it recovering a real
private-key coefficient on-device from timing alone, and part 6 recovers the **entire** ML-KEM-512 private key by the
same construction on-device (512/512), so confidentiality impact is High (C:H). This sits in the policy's Medium tier
("meaningful impact under favorable conditions").

Notes on the scoring, for wolfSSL's own assessment:

- We deliberately score the **non-physical** attacker (software timing from the host), because wolfSSL's policy
  excludes "physical access, physical-level side channels, or fault injection." A power/EM attacker would be AV:P
  and out of scope; we do not rely on that position.
- If wolfSSL treats host code as effectively unprivileged for this service (PR:N), the base rises to 6.2
  (still Medium). We score confidentiality High (C:H): the PoC recovers private-key material from the timing channel
  on-device (part 5) and recovers the full key by the same construction on-device (part 6, 512/512), so this is a
  demonstrated full-key disclosure, not merely "analytically clear."

wolfSSL performs its own severity assessment per the published rubric; this is input, not the final
classification.

---

## 11. Disclosure Coordination

**Requested embargo period:** 45 days from acknowledgement. The fix is small (Section 12), so this should be
comfortable; we will consider an extension if wolfSSL needs it for ecosystem coordination.

**Downstream coordination:** none specific on our side. We are not aware of a particular downstream integrator
affected beyond the general Cortex-M3 wolfCrypt user base.

**Public disclosure plans:** we plan a public write-up (PQShield blog and/or a paper) covering this finding and another
related finding, **after** the coordinated advisory is released. Tentative timing: following the end of the
embargo and the advisory publication. We will share a draft and coordinate timing before publishing, and will not
disclose during the embargo.

---

## 12. Suggested Fix

The leak is one instruction: the 64-bit `UMULL` that Cortex-M3 uses for the compression multiply early-terminates on
its operand (3 cycles when the coefficient is zero, 4 otherwise). The clean fix is to not use a variable-latency
multiply at all. **On Cortex-M3 the short multiply `MUL` (32×32→32) is a fixed single-cycle, data-independent
instruction** — it has no early-termination path. So compute the same 64-bit product
`(MLKEM_V54 << 10) * coeff + MLKEM_V54_HALF` from `MUL` partial products instead of one `UMULL`, and the compression
is constant-time by construction.

The coefficient is at most 12 bits (`[0, q) = [0, 3328]` after `csubq`), so the product splits into four 16×16→32
`MUL`s against the halves of the constant, accumulated with plain `ADDS`/`ADC`; because the result is `>> 54`, only
the high 32 bits of the sum are needed (`>> 22` of them). The sequence is value-identical to the original modulo
2^64 — verified for every coefficient in `[0, 3328]` and for both 10- and 11-bit compression, including the intended
high-end wrap (e.g. `Compress(3328) = 0`). `TO_COMP_WORD_10` as a statement-expression (`TO_COMP_WORD_11` is
identical with `MLKEM_V53 << 11` / `MLKEM_V53_HALF` / `>> 53`); the constant halves are taken from the existing
`MLKEM_V54*` macros as assembler immediates, so they track any change to those constants:

```c
#define TO_COMP_WORD_10(v, i, j, k) __extension__({ \
    unsigned int _c = (unsigned short)(v)[(i) * MLKEM_N + (j) + (k)]; \
    unsigned int _ql, _qh, _h, _t, _p; \
    __asm__( \
        "movw %[t], #%c[k0]\n\t  mul  %[ql], %[c], %[t]\n\t"   /* coeff * (K      & 0xffff) */ \
        "movw %[t], #%c[k1]\n\t  mul  %[qh], %[c], %[t]\n\t"   /* coeff * (K>>16  & 0xffff) */ \
        "adds %[ql], %[ql], %[qh], lsl #16\n\t"               /* low 32 bits of coeff*Klo  */ \
        "lsr  %[qh], %[qh], #16\n\t  adc %[qh], %[qh], #0\n\t" /* carry -> high bits        */ \
        "movw %[t], #%c[k2]\n\t  mul  %[h],  %[c], %[t]\n\t"   /* coeff * (K>>32  & 0xffff) */ \
        "movw %[t], #%c[k3]\n\t  mul  %[t],  %[c], %[t]\n\t"   /* coeff * (K>>48  & 0xffff) */ \
        "add  %[h],  %[h], %[t], lsl #16\n\t"                 /* coeff*Khi (fits 32 bits)  */ \
        "movw %[t], #%c[h0]\n\t  movt %[t], #%c[h1]\n\t"      /* round constant, low 32    */ \
        "adds %[t], %[ql], %[t]\n\t"                          /* carry into the high word  */ \
        "adc  %[p], %[h], %[qh]\n\t" \
        "movw %[t], #%c[h2]\n\t  movt %[t], #%c[h3]\n\t"      /* round constant, high 32   */ \
        "add  %[p], %[p], %[t]\n\t" \
        "lsr  %[p], %[p], #%c[sh]\n\t"                        /* ((K*coeff)+HALF) >> 54    */ \
        : [ql]"=&r"(_ql), [qh]"=&r"(_qh), [h]"=&r"(_h), [t]"=&r"(_t), [p]"=&r"(_p) \
        : [c]"r"(_c), \
          [k0]"i"((unsigned)(((MLKEM_V54 << 10)      ) & 0xffffu)), \
          [k1]"i"((unsigned)(((MLKEM_V54 << 10) >> 16) & 0xffffu)), \
          [k2]"i"((unsigned)(((MLKEM_V54 << 10) >> 32) & 0xffffu)), \
          [k3]"i"((unsigned)(((MLKEM_V54 << 10) >> 48) & 0xffffu)), \
          [h0]"i"((unsigned)(( MLKEM_V54_HALF        ) & 0xffffu)), \
          [h1]"i"((unsigned)(( MLKEM_V54_HALF  >> 16) & 0xffffu)), \
          [h2]"i"((unsigned)(( MLKEM_V54_HALF  >> 32) & 0xffffu)), \
          [h3]"i"((unsigned)(( MLKEM_V54_HALF  >> 48) & 0xffffu)), \
          [sh]"i"(54 - 32) \
        : "cc"); \
    (sword16)_p; })
```

Compiled for cortex-m3 at `-Os` this is ~14 single-cycle instructions with no `UMULL`/`UMLAL`/`UDIV` and no
data-dependent latency — a few instructions larger than the one `UMULL` it replaces, still multiply-based (no
division), and constant-time.

> **This is a Cortex-M3-specific implementation, and deliberately so.** The timing defect is a property of one core's
> multiplier, and the *fix* is equally core-specific. `MUL` is single-cycle on Cortex-M3 (and M4/M7), but the
> guarantee that a given multiply is data-independent has to be re-established for every architecture wolfSSL ships
> this code on: some cores have variable-latency short multiplies too, others expose different multiply/divide
> instructions, and a plain-C rewrite is at the mercy of whatever each compiler emits. The place to make "the
> compression multiply is constant-time" both *true* and *tested* is per target — which is why this is given as
> assembly with an explicit contract (no variable-latency multiply, no divide) rather than as portable C that merely
> looks constant-time. wolfSSL should port and timing-verify an equivalent on each supported core before release;
> this macro is the Cortex-M3 instance of that work, not a drop-in for all of them.

**Verified to build and to remove the instruction.** `./setup patched` applies exactly the two macros above to
`wc_mlkem_poly.c` and cross-builds into `wolfssl-build-patched`. In the resulting library the ML-KEM compression
contains **no `UMULL`**: the operand checker reports zero in `mlkem_vec_compress_10_c` / `mlkemkey_encapsulate`, and
the compression constant now feeds `movw`+`mul`, not `umull` (the only `UMULL`s left in the PoC binary are its own
part-1 and part-2 copies of the *original* instruction, kept for the measurement). Building the PoC against this
build and running it on the NUCLEO-F207ZG is the end-to-end check, switchable against the original via `WOLFSSL_BUILD`:

- part 3 still reports `shared secret matches the known-answer value: yes` (the fix is value-preserving);
- part 4 reports **every ciphertext decapsulating in the same number of cycles** (`timing is INPUT-INDEPENDENT
  (constant-time)`), versus the 1-cycle-per-zero-coefficient spread on the original build;
- parts 5 and 6 **stop without recovering any key material** (`ATTACK DOES NOT WORK on this build`).

The original build on the same board still recovers the full key (parts 5/6, 512/512), so the two runs bracket the
fix. (Absolute baselines differ between builds by a code-layout offset, not a timing signal; only within-build
differences carry information, and within the patched build there are none.)
