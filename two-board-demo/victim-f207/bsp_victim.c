// bsp_victim.c -- board support for the VICTIM (NUCLEO-F207ZG) in the two-board SPI timing demo.
// Register-level (no HAL), extending the single-board PoC's bsp.c with:
//   - SYSCLK. Clock select (precedence): VICTIM_USE_HSI > VICTIM_USE_HSE_120 > default (HSE 24 MHz).
//       default            : HSE (8 MHz ST-LINK MCO) -> PLL -> 24 MHz, 0 wait states, cycle-exact,
//                            crystal/MCO-referenced. Fast but still 0 WS (F207 is 0 WS up to 30 MHz;
//                            24 leaves margin), so no ART/flash jitter; 160/24 ~= 6.7 attacker
//                            ticks per victim cycle. This is the default for the two-board attack.
//       VICTIM_USE_HSI     : 16 MHz HSI (RC oscillator) -- for the RC-vs-crystal clock comparison.
//       VICTIM_USE_HSE_120 : 120 MHz HSE (max speed, but 3 WS + ART -> NOT cycle-exact; experiments).
//   - USART3 VCP (PD8/PD9) retarget for printf, with BRR recomputed for the chosen clock;
//   - the SPI3 and PF12-trigger GPIO pins (the SPI peripheral itself is set up in spi_slave.c);
//   - DWT cycle counter, _sbrk, and the newlib stubs (unchanged from bsp.c).
//
// NOTE: the PLL/flash register values are written from the STM32F207 reference manual but are not
// hardware-verified here. If the board hangs at boot, build with VICTIM_USE_HSI=1 (16 MHz HSI).
#include <stdint.h>
#include <sys/stat.h>

#ifndef VICTIM_USE_HSI
#define VICTIM_USE_HSI 0
#endif
#ifndef VICTIM_USE_HSE_120
#define VICTIM_USE_HSE_120 0
#endif

#define REG(a) (*(volatile uint32_t*)(a))
/* RCC */
#define RCC_CR       REG(0x40023800u)
#define RCC_PLLCFGR  REG(0x40023804u)
#define RCC_CFGR     REG(0x40023808u)
#define RCC_AHB1ENR  REG(0x40023830u)   /* GPIOA..G = bits 0..6 */
#define RCC_APB1ENR  REG(0x40023840u)   /* USART3=18, SPI3=15 */
#define FLASH_ACR    REG(0x40023C00u)
/* GPIO */
#define GPIOA_BASE 0x40020000u
#define GPIOB_BASE 0x40020400u
#define GPIOD_BASE 0x40020C00u
#define GPIOF_BASE 0x40021400u
#define MODER(b)  REG((b)+0x00u)
#define OTYPER(b) REG((b)+0x04u)
#define OSPEEDR(b)REG((b)+0x08u)
#define PUPDR(b)  REG((b)+0x0Cu)
#define ODR(b)    REG((b)+0x14u)
#define BSRR(b)   REG((b)+0x18u)
#define AFRL(b)   REG((b)+0x20u)
#define AFRH(b)   REG((b)+0x24u)
/* USART3 */
#define USART3_SR   REG(0x40004800u)
#define USART3_DR   REG(0x40004804u)
#define USART3_BRR  REG(0x40004808u)
#define USART3_CR1  REG(0x4000480Cu)
/* core */
#define SCB_VTOR    REG(0xE000ED08u)
#define DEMCR       REG(0xE000EDFCu)
#define DWT_CTRL    REG(0xE0001000u)
#define DWT_CYCCNT  REG(0xE0001004u)

#define USART_SR_TXE (1u << 7)

#if VICTIM_USE_HSI
#define APB1_HZ 16000000u   /* HSI 16 MHz, APB1/1 */
#elif VICTIM_USE_HSE_120
#define APB1_HZ 30000000u   /* 120/4 */
#else
#define APB1_HZ 24000000u   /* HSE 24 MHz default, APB1/1 */
#endif

void SystemInit(void)
{
  SCB_VTOR = 0x08000000u;  /* vector table in flash */
}

static void clock_init(void)
{
#if VICTIM_USE_HSI
  /* Reset default: HSI 16 MHz, no PLL (RC oscillator). */
  (void)0;
#elif VICTIM_USE_HSE_120
  /* The NUCLEO-F207ZG feeds an 8 MHz clock from ST-LINK into OSC_IN -> use HSE in BYPASS mode.
     HSEBYP may only be written while HSEON=0, so set bypass first, then enable. */
  RCC_CR |= (1u << 18);                              /* HSEBYP (external clock, not a crystal) */
  RCC_CR |= (1u << 16);                              /* HSEON */
  while (!(RCC_CR & (1u << 17))) { }                 /* HSERDY */

  /* Flash: 3 wait states for 120 MHz @ 3.3 V, with prefetch + I/D cache (ART). */
  FLASH_ACR = (1u << 8) | (1u << 9) | (1u << 10) | 3u;   /* PRFTEN | ICEN | DCEN | LATENCY=3 */

  /* PLL: VCO = 8MHz/PLLM*PLLN, SYSCLK = VCO/PLLP.  PLLM=8 (1MHz), PLLN=240 (240MHz), PLLP=2 -> 120MHz.
     PLLQ=5 (48MHz, unused). PLLSRC=HSE. */
  RCC_PLLCFGR = 8u | (240u << 6) | (0u << 16) | (1u << 22) | (5u << 24);
  RCC_CR |= (1u << 24);                              /* PLLON */
  while (!(RCC_CR & (1u << 25))) { }                 /* PLLRDY */

  /* Bus prescalers: AHB /1 (120), APB1 /4 (30, max 30), APB2 /2 (60, max 60). Then SW=PLL. */
  RCC_CFGR = (0u << 4) | (0b101u << 10) | (0b100u << 13);
  RCC_CFGR |= 0b10u;                                 /* SW = PLL */
  while (((RCC_CFGR >> 2) & 0b11u) != 0b10u) { }     /* SWS = PLL */
#else
  /* DEFAULT: HSE in BYPASS (8 MHz ST-LINK MCO) -> PLL -> 24 MHz, 0 wait states, cycle-exact,
     crystal/MCO-referenced. Fast but still 0 WS (F207 is 0 WS up to 30 MHz; 24 leaves margin) so there
     is no ART/flash jitter. HSEBYP may only be written while HSEON=0, so set bypass first. */
  RCC_CR |= (1u << 18);                              /* HSEBYP (external clock from ST-LINK MCO) */
  RCC_CR |= (1u << 16);                              /* HSEON */
  while (!(RCC_CR & (1u << 17))) { }                 /* HSERDY */
  FLASH_ACR = 0u;                                    /* 0 wait states @ 24 MHz -> cycle-exact */
  /* VCO = 8MHz/PLLM*PLLN, SYSCLK = VCO/PLLP. PLLM=8 (1MHz), PLLN=192 (192MHz), PLLP=8 -> 24 MHz. PLLSRC=HSE. */
  RCC_PLLCFGR = 8u | (192u << 6) | (0b11u << 16) | (1u << 22) | (4u << 24);
  RCC_CR |= (1u << 24);                              /* PLLON */
  while (!(RCC_CR & (1u << 25))) { }                 /* PLLRDY */
  RCC_CFGR = 0u;                                     /* AHB/1, APB1/1, APB2/1 (all 24 MHz) */
  RCC_CFGR |= 0b10u;                                 /* SW = PLL */
  while (((RCC_CFGR >> 2) & 0b11u) != 0b10u) { }     /* SWS = PLL */
#endif
}

static void uart_init(void)
{
  RCC_AHB1ENR |= (1u << 3);     /* GPIOD clock */
  RCC_APB1ENR |= (1u << 18);    /* USART3 clock */
  /* PD8, PD9 -> AF7 (USART3) */
  MODER(GPIOD_BASE) &= ~((3u << (8 * 2)) | (3u << (9 * 2)));
  MODER(GPIOD_BASE) |=  ((2u << (8 * 2)) | (2u << (9 * 2)));
  AFRH(GPIOD_BASE) &= ~((0xFu << ((8 - 8) * 4)) | (0xFu << ((9 - 8) * 4)));
  AFRH(GPIOD_BASE) |=  ((7u   << ((8 - 8) * 4)) | (7u   << ((9 - 8) * 4)));
  USART3_BRR = (APB1_HZ + 57600u) / 115200u;         /* OVER8=0: BRR = Fapb1 / baud */
  USART3_CR1 = (1u << 13) | (1u << 3) | (1u << 2);   /* UE | TE | RE */
}

/* Configure SPI3 + trigger GPIO pins (peripheral config is in spi_slave.c).
   SPI3 AF6 on PB3=SCK, PB4=MISO, PB5=MOSI, PA4=NSS. Trigger out on PF12. */
static void gpio_spi_trigger_init(void)
{
  RCC_AHB1ENR |= (1u << 0) | (1u << 1) | (1u << 5);  /* GPIOA | GPIOB | GPIOF */

  /* PB3/PB4/PB5 -> AF6, very-high speed */
  MODER(GPIOB_BASE) &= ~((3u << (3*2)) | (3u << (4*2)) | (3u << (5*2)));
  MODER(GPIOB_BASE) |=  ((2u << (3*2)) | (2u << (4*2)) | (2u << (5*2)));
  OSPEEDR(GPIOB_BASE) |= ((3u << (3*2)) | (3u << (4*2)) | (3u << (5*2)));
  AFRL(GPIOB_BASE) &= ~((0xFu << (3*4)) | (0xFu << (4*4)) | (0xFu << (5*4)));
  AFRL(GPIOB_BASE) |=  ((6u   << (3*4)) | (6u   << (4*4)) | (6u   << (5*4)));

  /* PA4 -> AF6 (SPI3_NSS, hardware slave select input) */
  MODER(GPIOA_BASE) &= ~(3u << (4*2));
  MODER(GPIOA_BASE) |=  (2u << (4*2));
  OSPEEDR(GPIOA_BASE) |= (3u << (4*2));
  AFRL(GPIOA_BASE) &= ~(0xFu << (4*4));
  AFRL(GPIOA_BASE) |=  (6u   << (4*4));

  /* PF12 -> push-pull output (trigger), idle low */
  MODER(GPIOF_BASE) &= ~(3u << (12*2));
  MODER(GPIOF_BASE) |=  (1u << (12*2));
  OSPEEDR(GPIOF_BASE) |= (3u << (12*2));
  BSRR(GPIOF_BASE) = (1u << (12 + 16));              /* PF12 = 0 */
}

void trigger_high(void) { BSRR(GPIOF_BASE) = (1u << 12); }
void trigger_low(void)  { BSRR(GPIOF_BASE) = (1u << (12 + 16)); }

static void dwt_init(void)
{
  DEMCR |= (1u << 24);          /* TRCENA */
  DWT_CYCCNT = 0;
  DWT_CTRL |= 1u;               /* CYCCNTENA */
}

static void uart_putc(int ch)
{
  while (!(USART3_SR & USART_SR_TXE)) { }
  USART3_DR = (uint32_t)(ch & 0xFF);
}

int _write(int file, const char* ptr, int len)
{
  (void)file;
  for (int i = 0; i < len; i++) {
    if (ptr[i] == '\n') uart_putc('\r');
    uart_putc(ptr[i]);
  }
  return len;
}

/* minimal heap for newlib (wolfCrypt allocates); grows from 'end' toward the stack. */
extern char end;
void* _sbrk(ptrdiff_t incr)
{
  static char* heap = 0;
  char* prev;
  if (heap == 0) heap = &end;
  prev = heap;
  heap += incr;
  return prev;
}

int _close(int f){ (void)f; return -1; }
int _fstat(int f, struct stat* st){ (void)f; st->st_mode = S_IFCHR; return 0; }
int _isatty(int f){ (void)f; return 1; }
int _lseek(int f, int p, int w){ (void)f; (void)p; (void)w; return 0; }
int _read(int f, char* p, int l){ (void)f; (void)p; (void)l; return 0; }
void _exit(int c){ (void)c; while(1){ } }
void _kill(int pid, int sig){ (void)pid; (void)sig; }
int _getpid(void){ return 1; }

void bsp_init(void);
void bsp_init(void)
{
  clock_init();
  uart_init();
  gpio_spi_trigger_init();
  dwt_init();
}

void victim_run(void);

int main(void)
{
  bsp_init();
  victim_run();
  while (1) { }
}
