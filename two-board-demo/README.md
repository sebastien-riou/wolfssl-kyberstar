# Two-board remote ML-KEM key-recovery demo (SPI)

A real two-board version of the single-board attack in the repo root. The **attacker** board holds no
key: it crafts chosen ML-KEM-512 ciphertexts, sends them to the **victim** over SPI, times the victim's
decapsulation, and recovers the victim's whole private key from timing alone.

- **Attacker** — NUCLEO-U5A5ZJ-Q (STM32U5A5, Cortex-M33), "**application processor**" role. SPI master,
  160 MHz, TIM2 input capture. No crypto library: only integer ciphertext crafting + recovery
  (`attacker-u5a5/Core/Src/attacker.c`, ported from the root `poc.c` part 6) and SPI/timer timing.
- **Victim** — NUCLEO-F207ZG (STM32F207, Cortex-M3), "**secure element**" role. SPI slave. Holds a
  long-lived ML-KEM-512 key (the fixed KAT seed) and runs unmodified wolfCrypt 5.9.4 decapsulation
  (`victim-f207/victim.c`).

The victim's `kat` key is the same deterministic test key the single-board PoC uses, so the attacker
verifies its recovered key against `kat_s0.h` (`kat_s[512]`). No real secret is at risk. Each board prints
a `build-id: … fw-crc32=… built=…` line at boot (whole-flash CRC32) so you can confirm exactly which binary
is running.

## The result: this remote timing attack is clock-quality-limited

The leak (the compression `UMULL`) is ~1 cycle per query and is **not** amplifiable (it is on the
re-encrypted `u'`, a hash of the message). Resolving that 1 cycle remotely therefore depends entirely on
how stable the attacker's and victim's clocks are **relative to each other** (the attacker measures the
victim's pulse on its own counter). Measured on these boards (mode T, below):

| clock sources (attacker ↔ victim) | relative noise | 1-cycle leak on a full decap |
|---|---|---|
| both **RC** (HSI) | ~**161 ppm** | buried → remote attack **defeated** |
| attacker **crystal**, victim **RC** | ~**172 ppm** | still buried → **the victim's clock gates it** |
| two **independent crystals** (HSE) | ~**0.01 ppm** | resolved → remote attack **works** |
| **shared clock** (AP fans its crystal to the SE) | ~**0 ppm**, coherent | trivially resolved, single-shot |

The 2nd row is the key one: cleaning up only the *attacker's* clock (RC→crystal) leaves the floor unchanged
(~161 → ~172 ppm) — the **victim's (secure element's) clock dominates the relative noise**, so an RC-clocked
SE is *accidentally* hardened against this remote channel no matter how good the attacker's clock is. Only
cleaning the *victim's* clock drops it to ~0.01 ppm — and a shared clock (AP → SE) removes even that margin.
**Mode A** (victim reports its own exact DWT count) always recovers 512/512 and is the reference; **mode C**
(black-box pulse timing) is the real remote channel whose success this table characterizes. **Mode I** (the
IRQ-latency model, no victim-internal bracket) also recovers the key on the crystal build, but at ~**15×** the
queries of mode C (auto-sized ~30 reps vs 2) — the extra cost is averaging out the secure element's
command-service jitter rather than any weakness in the leak itself.

## Interactive menu

The attacker prints a menu on its VCP and runs one action per keypress (type the letter in your terminal):

```
  a : mode A only  -- exact DWT oracle (victim reports its cycle count; the reference, 512/512)
  c : mode C only  -- black-box: attacker times the PF12 pulse on TIM2; finds i0 itself
  i : mode I only  -- IRQ model: attacker times command-end -> victim data-ready edge
  b : both         -- mode A then mode C (C reuses A's i0), prints the combined RESULT
  k : auto-recover -- escalate reps until the recovered key passes a real public-key check (no answer key)
  t : channel self-test -- can we resolve 1 cycle? short + decap-length pulses, NO decap
  j : mode-I jitter test -- fixed cts, bit-bang vs HAL command-end stamp (no recovery)
  s : setup        -- tune reps / coefficient range at runtime (no rebuild)
  p : ping victim
```

- **Setup (`s`)** opens a sub-menu to change the attacker-side knobs live, no rebuild: `NREPS_C/_ANCHOR`,
  `NREPS_I/_ANCHOR`, `COEF_START/COEF_COUNT` (recover a subset to iterate fast), and the mode-T rep counts.
  Pick a number, type the new value, Enter (empty = keep). Great for tuning mode I's averaging on a small
  `COEF_COUNT` before committing to a full run. Setting a per-ciphertext rep count (`NREPS_C`/`NREPS_I`) to
  **`0` = auto**: the attacker measures the per-rep jitter on the m0 anchor and sizes the grid reps from it
  and the found gap (`n = (8·sd/gap)²`, clamped `[2, 256]`) — a clean channel lands at 2, a jittery one scales
  up, a bigger gap needs fewer. Mode I ships `NREPS_I=0` (auto) by default.
- Progress lines during `c`/`i` also show the running tally: `progress N/M (idx j): X ok, Y bad`.

- **Mode C** uses an accumulated **mean** of `NREPS_C` pulses per ciphertext and a **least-squares**
  hypothesis test; it finds the message bit `i0` on its own, so it is fully black-box.
- **Mode I** is the realistic framing of the same signal: the trigger is treated as a one-edge
  **data-ready IRQ** (as real secure elements expose), and the attacker starts its TIM2 at its *own*
  end-of-SPI-command (a software TIM2 read right after the blocking SPI send) and stops at the victim's done
  edge — measuring command→response latency. Mode I does **not** get mode C's victim-internal start bracket,
  so its measurement includes the victim's *command-service* latency: the time from "last byte clocked" to
  "decap starts", which is one **RXNE-poll period** on the victim (~16–20 ticks here) and jitters randomly
  across reps (the two crystals drift the poll phase). That jitter is ciphertext-independent, so it averages
  out — but it means mode I needs **far more averaging** than mode C (`NREPS_I` ≫ `NREPS_C`). It ships with
  `NREPS_I=0` (**auto**): the reps are sized from the measured jitter and gap, typically ~30 per ciphertext
  (vs mode C's 2). Its anchor gap still matches mode C's leak; run `c` and `i` back-to-back to confirm.
  - A tempting "fix" — bit-banging the last command byte to hardware-timestamp the exact end-of-transfer —
    gives a lovely low-jitter stamp but is **ciphertext-dependent by ~8 ticks** (the start reference ends up
    correlated with the ciphertext), which *corrupts* recovery. Mode **`j`** was built to catch exactly this
    (see below); the plain-HAL software stamp is unbiased, so that is what mode I uses.
- **Mode J** (`j`) is the mode-I analogue of mode T: a pure channel self-test, on two **fixed** ciphertexts
  (`m0` all-zero, `m1` = `e_i0`) with no recovery. It reports, per message, the `width` (victim-only pulse,
  the clean floor), the `handoff` (command-end → decap-start), and the `latency` (command-end → done), for
  **both** command-end references (bit-bang and HAL). The decisive line is the `handoff` difference `m1−m0`:
  it is pre-decap so it *must* be ~0 — a nonzero value exposes a ciphertext-dependent start reference. Run it
  after any change to the mode-I timing path.
- **Mode K** (`k`) is the realistic **closed loop**: instead of *guessing* how many reps mode I needs, it
  starts with a few, recovers the whole key, and asks a **real ML-KEM public-key check** whether the key is
  right — if not, it adds reps and repeats until it passes. The attacker holds no answer key; it links
  wolfCrypt (a Cortex-M33 build, `wolfssl-build-m33`) and verifies the recovered secret `s` against the
  victim's **public** key `pk` with `poc_mlkem512_check_s`: compute `e = t − A·s` and accept iff every
  coefficient is in `[−3, 3]` (the CBD-η1 bound the true error satisfies). A wrong `s` makes `A·(s_true−s)`
  pseudo-random, so `e` spreads over `[0, q)` — the test passes **only** for the real key (false-accept prob
  ≈ `(7/3329)^512`). Because the loop *accumulates* measurements and the check is deterministic, stepping the
  reps `+1` at a time and stopping at the first PASS lands on the **exact minimum** rep count with no wasted
  queries (`ADAPT_STEP` in setup coarsens the step if the per-round output is tedious). Each round also
  prints a `KAT X/512` cross-check so you can see `pk-check PASS ⟺ 512/512`. `pk` ships in
  `attacker-u5a5/Core/Inc/kat_pk0.h`, exported host-side by `host-validation/` (which also self-tests the
  very same verifier). This is the demo's answer to "how do you know when you've recovered the key?" without
  peeking at the secret.
- **Modes C and I are stoppable:** press any key during the run and it finishes the current coefficient,
  starts no new one, and prints `processed N/512: C correct, (N-C) incorrect` — so you can cut a long run
  short and still see the score. (`COEF_START`/`COEF_COUNT` in `attacker.c` also bound the range up front.)
- **Mode T** is a pure measurement-channel check (no crypto): the victim emits PF12 pulses of a
  controlled cycle count (exact 1-cycle steps via a NOP sled), short and decap-length, and the attacker
  reports resolution (ticks/cycle), per-sample noise, and the **ppm** figures in the table above. Run it
  first as a sanity check after any wiring/clock change.

## Wiring (3.3 V, no level shifter)

SPI3 is pin-for-pin on the CN7 header of both Nucleo-144 boards:

| Function | Attacker U5A5 (master) | Victim F207 (slave) |
|---|---|---|
| SCK  | PB3 — CN7-15 | PB3 — CN7-15 |
| MOSI | PB5 — CN7-13 | PB5 — CN7-13 |
| MISO | PB4 — CN7-19 | PB4 — CN7-19 |
| NSS  | PA4 — CN7-17 | PA4 — CN7-17 |
| GND  | CN7-8 | CN7-8 |
| Trigger | PA0/TIM2_CH1 — CN10-29 (capture **in**) | PF12 — CN7-20 (pulse **out**) |

**Shared-clock option (`SHARED_CLK=1` build only):** the attacker emits 8 MHz on MCO1/PA8; wire it to the
victim's external-oscillator input:

| | Attacker U5A5 | Victim F207 |
|---|---|---|
| Clock | PA8 / MCO1 — CN12-23 (Arduino D33), clock **out** | PH0-OSC_IN — CN11-29, clock **in** |

On the victim set solder bridges **SB148 ON, SB112 OFF, SB149 OFF** (SB8/SB9 already OFF) — UM1974 §7.8.1
"Oscillator from external PF0/PH0". Power/boot the **attacker first** (so MCO is present) then reset the
victim, which waits for its HSE on that pin.

printf VCPs: victim USART3 (PD8/PD9), attacker USART1 (PA9/PA10), both 115200 8N1 over their on-board ST-LINK.

## SPI protocol (8-bit, mode 0, master = attacker)

- **PING** `0x00`: master clocks 1 more byte → victim returns `0xA5`.
- **DECAP** `0x01` + 768-byte ciphertext: victim decapsulates (pulsing PF12); master waits for the PF12
  falling edge, then clocks 5 bytes → victim returns `0xA5` + 4-byte little-endian DWT cycle count.
- **PULSE** `0x02` + 1 byte `k`: victim emits a short PF12 pulse of (base + `k`) CPU cycles → `0xA5`. (mode T)
- **PULSE_LONG** `0x03` + 1 byte `k`: victim emits a decap-length PF12 pulse of (~1 Mcycle + `k`) → `0xA5`. (mode T)

## Build — clock configurations

HSE (crystal) is now the **default** on both boards. Every earlier configuration remains one flag away —
**nothing was removed**; the previous 16 MHz-HSI and 120 MHz-HSE victim builds and the HSI attacker are all
still selectable:

| command | victim (SE) | attacker (AP) | purpose |
|---|---|---|---|
| `./build-all` | 24 MHz HSE (xtal) | 160 MHz HSE (xtal) | **default** — remote attack works (~0.01 ppm) |
| `VIC_HSI=1 ./build-all` | 16 MHz HSI (RC) | 160 MHz HSE | victim's RC clock gates it (~172 ppm measured, fails) |
| `ATT_HSI=1 ./build-all` | 24 MHz HSE | 160 MHz HSI (RC) | attacker RC alone (lower bound ~victim-xtal floor; not yet measured) |
| `VIC_HSI=1 ATT_HSI=1 ./build-all` | 16 MHz HSI | 160 MHz HSI | all-RC baseline (~161 ppm, defeated) |
| `HSE120=1 ./build-all` | 120 MHz HSE | 160 MHz HSE | max-speed victim (3 WS + ART, NOT cycle-exact) |
| `SHARED_CLK=1 ./build-all` | 24 MHz from the AP's clock | 160 MHz HSE + 8 MHz on MCO1/PA8 | shared-clock PCB model (~0 ppm) |

Flags combine. Extras: `./build-all clean` (clean first); `GCC_PATH=/path/bin ./build-all` (toolchain);
`HSE_HZ=8000000 ./build-all` (if an attacker board's quartz is 8 MHz, not the default 16 MHz). The first
build runs the repo-root `./setup` twice (once, each a few minutes): the **M3** wolfCrypt the victim links
(`wolfssl-build`), and the **M33** wolfCrypt the attacker links for the mode-`k` public-key check
(`wolfssl-build-m33`, which carries `poc_mlkem512_check_s`; see `apply-verifier-patch.py`).

Per-board equivalents:

```
cd ../ && ./setup && ./setup m33 && cd two-board-demo     # wolfCrypt: victim (M3) + attacker (M33), once each
make -C victim-f207 [VIC_HSI=1 | HSE120=1]               # cortex-m3 (default = 24 MHz HSE)
make -C attacker-u5a5 GCC_PATH=/opt/toolchains/arm-none-eabi-gcc/xpack-arm-none-eabi-gcc-14.2.1-1.1/bin \
     [ATT_HSI=1 | SHARED_CLK=1 | HSE_HZ=8000000]         # cortex-m33 (default = 160 MHz HSE); links wolfssl-build-m33
```

## Flash & run (two ST-LINKs)

```
./flash-all                       # auto-detect + flash both (victim first, then attacker)
./flash-all --list                # list attached probes and their device IDs
./flash-all <victim_idx> <attacker_idx>   # or pass the ST-LINK indices explicitly
```

Open both VCPs at 115200. Expected: the victim prints its `build-id`, `decap self-check: … jitter 0
(cycle-exact)`, and `ready: serving SPI decap + pulse-self-test commands`; the attacker prints its
`build-id`, `victim PING: ACK ok`, and the menu. Type `t` first (channel sanity), then `c` or `b` for the
key recovery, or `k` to let it escalate reps until the recovered key passes the public-key check on its own.
The `build-id` CRCs change with any config, so they confirm the flashed binaries before a run.

## Notes / to verify on hardware

- Register-level details (F207 PLL/flash, SPI3 slave timing, U5A5 clock/AF setup) are written from the
  board reference manuals and are not exhaustively hardware-verified; both firmwares compile cleanly.
- The victim's decap must be **cycle-exact** (self-check `jitter 0`) for mode C — this holds at 0 wait
  states, i.e. ≤ 30 MHz (default 24 MHz; the 120 MHz `HSE120` build is not cycle-exact and is for
  experiments only). If the victim shows `jitter != 0`, drop to a lower-clock build.
- Mode C robustness is set by `NREPS_C` in `attacker.c` (default 2 — the crystal channel is near
  quantization-limited; with a shared clock `NREPS_C=1` suffices). All timeouts (`WAIT_TRIGGER_TIMEOUT`)
  are `#define`d with `0 = block forever` for single-step debugging.
- SPI is 5 MHz; the victim SPI slave needs SCK ≤ fPCLK/2, satisfied for every victim clock here (≥ 16 MHz).
