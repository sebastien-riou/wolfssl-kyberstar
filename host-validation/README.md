# Host validation of the part-5 key-recovery construction

This directory proves, against **real wolfCrypt 5.9.4**, that the chosen-ciphertext construction used by the
firmware's part 5 is byte-exact and actually recovers private-key coefficients — before trusting the on-device
(timing) version. It is **supporting evidence, not part of the shipped PoC**: the firmware
(`../poc.c`) links **unmodified** wolfCrypt. The harnesses here link a *host* wolfCrypt built with three debug hooks
so the construction can be checked directly.

## Run

```
./run.sh          # needs gcc + autoconf/automake/libtool; builds host wolfCrypt and runs both harnesses
```

It extracts `../wolfssl-5.9.4-stable.tar.gz`, applies the hooks (string-anchored, below), builds a host
`libwolfssl.a`, and runs the two programs.

## The three host-only hooks (applied by `run.sh`, never in the firmware)

| hook | where | exposes |
|------|-------|---------|
| `poc_host_hook_msg`    | after `mlkem_to_msg` (decapsulate) | decrypted `m'` (hidden on device by implicit reject) |
| `poc_host_hook_uzeros` | after `csubq` in `mlkem_vec_compress_10_c` | `#zeros(u')` before compress (device oracle) |
| `poc_host_hook_s`      | before `mlkem_keygen_seeds` (keygen) | true secret `s`, normal domain (exact ground truth) |

## What each harness shows

- **`validate.c`** — mirrors wolfCrypt's `Decompress_10` / `Decompress_4` / `Compress_1` in a few lines, crafts the
  ciphertexts, and for every oracle-readable target bit recovers `s[0][j]` using **only** `#zeros(u')` (the device's
  timing value). It checks each recovery against the exact keygen truth and reports, for the fixed KAT key:
  all high-confidence (margin ≥ 3) recoveries correct, and one demonstrated coefficient. It also writes `kat_s0.h`,
  the firmware's verification table (copy it to the PoC root if it changes).
- **`part5_check.c`** — replays the firmware's exact part-5 logic (two `β=0` reject-path anchors, nearest-anchor
  classification, hypothesis test) and recovers the recommended target coefficient, confirming the on-device logic
  minus the (M3-specific) timing.
- **`full_recover.c`** — the firmware's part-6 logic: a monomial shift `u = β·X^t` maps every coefficient of both
  secret polynomials onto one calibrated message bit, recovering the **entire** ML-KEM-512 private key (512/512)
  from the oracle. Reports the oracle-query count, which sizes the on-device run.

## Why the device result is trustworthy from this

On the M3 the whole decapsulation is cycle-exact (PoC part 4: jitter 0), and `time = baseline − #zeros(u')` with
exactly 1 cycle per zero coefficient. So the device reads the same oracle these harnesses read directly; the
construction, conventions, and recovery logic validated here are what the firmware runs.

**Scope of this validation.** These harnesses use `#zeros(u')` as the oracle, which models the *compression* term
only. They validate the chosen-ciphertext construction, the byte encodings, and the recovery logic — not the
device's absolute decap timing. Device-only timing terms (e.g. the one-time matrix-A generation cost paid by a
freshly generated key's first decapsulation, which the firmware warms up past before calibrating) do not appear here
and must be confirmed on the board.
