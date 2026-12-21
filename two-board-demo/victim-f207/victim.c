// victim.c -- VICTIM decapsulation service (NUCLEO-F207ZG) for the two-board SPI timing demo.
// Holds a long-lived ML-KEM-512 key (from the fixed KAT seed) and answers the attacker's chosen
// ciphertexts over SPI3. For each DECAP command it:
//   - pulses PF12 high around wc_MlKemKey_Decapsulate (the attacker hardware-captures this = mode C),
//   - times the decap with its own DWT counter and returns that count with the ACK (= mode A).
// Links the unmodified wolfCrypt 5.9.4 built by the repo-root ./setup (cortex-m3).
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>

#include "kat.h"            /* kat_keygen_seed[64] : the victim's long-lived key */
#include "spi_slave.h"

#define DWT_CYCCNT (*(volatile uint32_t*)0xE0001004u)
#define CTSZ WC_ML_KEM_512_CIPHER_TEXT_SIZE   /* 768 */
#define CMD_PING  0x00
#define CMD_DECAP 0x01
#define CMD_PULSE 0x02     /* channel self-test: short PF12 pulse of a controlled cycle count */
#define CMD_PULSE_LONG 0x03/* channel self-test: decap-length PF12 pulse + a controlled cycle count */
#define RESP_ACK  0xA5

extern void trigger_high(void);
extern void trigger_low(void);

/* ---- build identity: CRC32 over the whole device flash (simple, always valid) ----
 * Fingerprints the exact binary running (code + wolfCrypt lib + clock variant). Unused flash reads
 * 0xFF, so the value is reproducible when the device is mass-erased before programming; any build
 * change changes the CRC regardless. Nibble-table CRC32 (poly 0xEDB88320) keeps the boot scan fast. */
#define FW_FLASH_SIZE (1024u * 1024u)   /* STM32F207ZG: 1024 KB flash at 0x08000000 */
static void fw_print_build_id(const char *role)
{
  static const uint32_t t[16] = {
    0x00000000,0x1DB71064,0x3B6E20C8,0x26D930AC,0x76DC4190,0x6B6B51F4,0x4DB26158,0x5005713C,
    0xEDB88320,0xF00F9344,0xD6D6A3E8,0xCB61B38C,0x9B64C2B0,0x86D3D2D4,0xA00AE278,0xBDBDF21C };
  const uint8_t *flash = (const uint8_t *)0x08000000u;
  uint32_t crc = 0xFFFFFFFFu;
  for (uint32_t i = 0; i < FW_FLASH_SIZE; i++) {
    crc ^= flash[i];
    crc = (crc >> 4) ^ t[crc & 0xF];
    crc = (crc >> 4) ^ t[crc & 0xF];
  }
  crc = ~crc;
  printf("build-id: %s fw-crc32=0x%08lX flash=%luKB built=%s %s\n",
         role, (unsigned long)crc, (unsigned long)(FW_FLASH_SIZE / 1024u), __DATE__, __TIME__);
}

static MlKemKey key;
static byte     ct[CTSZ];
static byte     ss[WC_ML_KEM_SS_SZ];

/* One timed decapsulation with the trigger pulse bracketing it; returns the DWT cycle count. */
static uint32_t timed_decap(const byte *c)
{
  trigger_high();
  uint32_t t0 = DWT_CYCCNT;
  (void)wc_MlKemKey_Decapsulate(&key, ss, c, CTSZ);  /* implicit-reject ok: we only time it */
  uint32_t dt = DWT_CYCCNT - t0;
  trigger_low();
  return dt;
}

/* Channel self-test (no decap, no key). Two pulse shapes, both with EXACT 1-cycle resolution on the
 * variable part (a computed branch into a NOP sled: k and k+1 differ by exactly one CPU cycle):
 *   pulse_cycles()      : short pulse (fixed NOP base + k) -- sanity-checks the capture path;
 *   pulse_cycles_long() : decap-length pulse (deterministic ~1 Mcycle base + k) -- the decap-equivalent
 *                         case, where async-clock drift over the long interval is the real challenge.
 * The constant base cancels in the attacker's anchor difference; only the +k cycles carry the signal. */
#define PULSE_SLED_MAX   64        /* keep in sync with the ".rept 64" sled block below */
#define PULSE_BASE_NOPS  64        /* short-pulse fixed base (keep in sync with ".rept 64") */
#define PULSE_LONG_ITERS 160000u   /* long-pulse coarse base ~1.1 Mcycles (~70 ms @16 MHz): ~decap len */

/* Execute exactly k extra CPU cycles via a computed branch into a NOP sled (1-cycle granularity).
 * noinline: a single sled with constant call overhead (which cancels in the anchor difference). */
static void __attribute__((noinline)) sled_cycles(uint32_t k)
{
  if (k > PULSE_SLED_MAX) k = PULSE_SLED_MAX;
  __asm__ volatile(
    "   adr.w r2, 2f            \n"   /* r2 = address just past the NOP sled    */
    "   subs  r2, r2, %0, lsl #1\n"   /* enter so exactly k NOPs remain         */
    "   orrs  r2, r2, #1        \n"   /* Thumb bit                              */
    "   bx    r2               \n"
    "1: .rept 64                \n"
    "   nop                     \n"
    "   .endr                   \n"
    "2:                         \n"
    : : "r"(k) : "r2", "cc", "memory");
}

/* Short pulse: fixed NOP base + k cycles. */
static void pulse_cycles(uint32_t k)
{
  trigger_high();
  __asm__ volatile(".rept 64\n\t nop\n\t .endr\n" ::: "memory");   /* fixed base (PULSE_BASE_NOPS) */
  sled_cycles(k);
  trigger_low();
}

/* Long pulse (~decap length): deterministic coarse base + k cycles. The coarse base is a fixed-count
 * volatile loop (cycle-exact at 16 MHz, 0 wait states), so it adds no victim-side variation -- the
 * attacker's per-rep spread here reflects async-clock drift over a decap-length interval. */
static void pulse_cycles_long(uint32_t k)
{
  trigger_high();
  for (volatile uint32_t i = 0; i < PULSE_LONG_ITERS; i++) { }
  sled_cycles(k);
  trigger_low();
}

void victim_run(void)
{
  int ret;
  printf("\n==== two-board ML-KEM timing demo: VICTIM (F207, SPI slave) ====\n");
  fw_print_build_id("VICTIM-F207");

  ret = wc_MlKemKey_Init(&key, WC_ML_KEM_512, NULL, INVALID_DEVID);
  if (ret == 0) ret = wc_MlKemKey_MakeKeyWithRandom(&key, kat_keygen_seed, sizeof kat_keygen_seed);
  if (ret != 0) { printf("key setup failed: %d\n", ret); for(;;){} }

  /* Warm-up: the first decap of a fresh key pays a one-time ~158k-cycle matrix-A cost; run a few so
     every served decap below is at the warm, steady-state baseline. ct is all-zero (valid to time). */
  memset(ct, 0, sizeof ct);
  for (int i = 0; i < 4; i++) (void)timed_decap(ct);

  /* Jitter self-check: decap the same ciphertext 8x; at 120 MHz the ART/flash path must be cycle-exact
     (min==max) for the 1-cycle leak to be resolvable. If jitter != 0, rebuild bsp with VICTIM_USE_HSE_120=0. */
  uint32_t mn = 0xffffffffu, mx = 0;
  for (int i = 0; i < 8; i++) { uint32_t d = timed_decap(ct); if (d < mn) mn = d; if (d > mx) mx = d; }
  printf("decap self-check: min %lu max %lu jitter %lu  %s\n",
         (unsigned long)mn, (unsigned long)mx, (unsigned long)(mx - mn),
         (mx == mn) ? "(cycle-exact)" : "(JITTER != 0 -- lower the clock)");

  spi3_slave_init();
  printf("ready: serving SPI decap + pulse-self-test commands\n");

  for (;;) {
    uint8_t cmd = spi_rx_byte();
    if (cmd == CMD_DECAP) {
      spi_rx(ct, CTSZ);
      uint32_t dt = timed_decap(ct);
      uint8_t resp[5] = { RESP_ACK, (uint8_t)dt, (uint8_t)(dt >> 8), (uint8_t)(dt >> 16), (uint8_t)(dt >> 24) };
      spi_tx(resp, 5);
    } else if (cmd == CMD_PING) {
      uint8_t resp = RESP_ACK;
      spi_tx(&resp, 1);
    } else if (cmd == CMD_PULSE) {
      uint8_t k; spi_rx(&k, 1);             /* 1 param byte: pulse width in extra CPU cycles */
      pulse_cycles(k);                      /* short self-test pulse (attacker captures it) */
      uint8_t resp = RESP_ACK;
      spi_tx(&resp, 1);
    } else if (cmd == CMD_PULSE_LONG) {
      uint8_t k; spi_rx(&k, 1);             /* 1 param byte: extra cycles atop the decap-length base */
      pulse_cycles_long(k);                 /* decap-length self-test pulse */
      uint8_t resp = RESP_ACK;
      spi_tx(&resp, 1);
    } else {
      uint8_t resp = 0x00;
      spi_tx(&resp, 1);
    }
  }
}
