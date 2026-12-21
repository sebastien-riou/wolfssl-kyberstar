// Minimal register-level board support for the NUCLEO-F207ZG (STM32F207ZG, Cortex-M3): SYSCLK at the chip's
// 120 MHz maximum (from the 8 MHz ST-LINK MCO via PLL; set POC_USE_HSE_120=0 to fall back to the reset-default
// 16 MHz HSI), USART3 on PD8/PD9 wired to the ST-LINK virtual COM port, the DWT cycle counter, and a printf
// retarget. No HAL, no CubeMX. The startup file (startup_stm32f207xx.s) calls SystemInit then main.
//
// The DWT counts *core cycles*, so the measured counts -- and the 1-cycle compression leak -- are clock-
// independent; 120 MHz only makes the many-decapsulation runs (parts 4b/5/6) ~7.5x faster in wall-clock. The
// absolute whole-decap baseline differs from a 16 MHz run (flash wait states at 120 MHz), but part 4a re-checks
// that the decap is still cycle-exact (jitter 0); if it is not on your board, rebuild with POC_USE_HSE_120=0.
#include <stdint.h>
#include <sys/stat.h>

#ifndef POC_USE_HSE_120
#define POC_USE_HSE_120 1
#endif

#define REG(a) (*(volatile uint32_t*)(a))
// RCC
#define RCC_CR       REG(0x40023800u)
#define RCC_PLLCFGR  REG(0x40023804u)
#define RCC_CFGR     REG(0x40023808u)
#define RCC_AHB1ENR REG(0x40023830u)   // bit 3: GPIOD
#define RCC_APB1ENR REG(0x40023840u)   // bit 18: USART3
#define FLASH_ACR    REG(0x40023C00u)

#if POC_USE_HSE_120
#define APB1_HZ 30000000u   // 120/4
#else
#define APB1_HZ 16000000u   // HSI
#endif
// GPIOD
#define GPIOD_MODER REG(0x40020C00u)
#define GPIOD_AFRH  REG(0x40020C24u)
// USART3
#define USART3_SR   REG(0x40004800u)
#define USART3_DR   REG(0x40004804u)
#define USART3_BRR  REG(0x40004808u)
#define USART3_CR1  REG(0x4000480Cu)
// core
#define SCB_VTOR    REG(0xE000ED08u)
#define DEMCR       REG(0xE000EDFCu)
#define DWT_CTRL    REG(0xE0001000u)
#define DWT_CYCCNT  REG(0xE0001004u)

#define USART_SR_TXE (1u << 7)
#define USART_SR_TC  (1u << 6)

void SystemInit(void)
{
  SCB_VTOR = 0x08000000u;  // vector table in flash
}

static void clock_init(void)
{
#if POC_USE_HSE_120
  // NUCLEO-F207ZG feeds an 8 MHz clock from ST-LINK into OSC_IN -> use HSE in BYPASS mode.
  // HSEBYP may only be written while HSEON=0, so set bypass first, then enable.
  RCC_CR |= (1u << 18);                              // HSEBYP (external clock, not a crystal)
  RCC_CR |= (1u << 16);                              // HSEON
  while (!(RCC_CR & (1u << 17))) { }                 // HSERDY

  // Flash: 3 wait states for 120 MHz @ 3.3 V, with prefetch + I/D cache (ART).
  FLASH_ACR = (1u << 8) | (1u << 9) | (1u << 10) | 3u;

  // PLL: VCO = 8MHz/PLLM*PLLN, SYSCLK = VCO/PLLP.  PLLM=8 (1MHz), PLLN=240 (240MHz), PLLP=2 -> 120MHz.
  // PLLQ=5 (48MHz, unused). PLLSRC=HSE.
  RCC_PLLCFGR = 8u | (240u << 6) | (0u << 16) | (1u << 22) | (5u << 24);
  RCC_CR |= (1u << 24);                              // PLLON
  while (!(RCC_CR & (1u << 25))) { }                 // PLLRDY

  // AHB /1 (120), APB1 /4 (30, max 30), APB2 /2 (60, max 60); then SW = PLL.
  RCC_CFGR = (0u << 4) | (0b101u << 10) | (0b100u << 13);
  RCC_CFGR |= 0b10u;                                 // SW = PLL
  while (((RCC_CFGR >> 2) & 0b11u) != 0b10u) { }     // SWS = PLL
#else
  (void)0;   // reset default: HSI 16 MHz, no PLL
#endif
}

static void uart_init(void)
{
  RCC_AHB1ENR |= (1u << 3);    // GPIOD clock
  RCC_APB1ENR |= (1u << 18);   // USART3 clock
  // PD8, PD9 to alternate-function mode (MODER = 0b10)
  GPIOD_MODER &= ~((3u << (8 * 2)) | (3u << (9 * 2)));
  GPIOD_MODER |=  ((2u << (8 * 2)) | (2u << (9 * 2)));
  // AF7 (USART3) on PD8, PD9 (AFRH handles pins 8..15)
  GPIOD_AFRH &= ~((0xFu << ((8 - 8) * 4)) | (0xFu << ((9 - 8) * 4)));
  GPIOD_AFRH |=  ((7u   << ((8 - 8) * 4)) | (7u   << ((9 - 8) * 4)));
  USART3_BRR = (APB1_HZ + 57600u) / 115200u;   // OVER8=0: BRR = Fapb1 / baud (0x8B at 16 MHz)
  USART3_CR1 = (1u << 13) | (1u << 3) | (1u << 2);  // UE | TE | RE
}

static void dwt_init(void)
{
  DEMCR |= (1u << 24);         // TRCENA
  DWT_CYCCNT = 0;
  DWT_CTRL |= 1u;              // CYCCNTENA
}

static void uart_putc(int ch)
{
  while(!(USART3_SR & USART_SR_TXE)) { }
  USART3_DR = (uint32_t)(ch & 0xFF);
}

// printf retarget (newlib calls _write)
int _write(int file, const char* ptr, int len)
{
  (void)file;
  for(int i = 0; i < len; i++){
    if(ptr[i] == '\n') uart_putc('\r');
    uart_putc(ptr[i]);
  }
  return len;
}

// minimal heap for newlib (wolfCrypt may allocate); grows from the linker 'end' symbol toward the stack.
extern char end;
void* _sbrk(ptrdiff_t incr)
{
  static char* heap = 0;
  char* prev;
  if(heap == 0) heap = &end;
  prev = heap;
  heap += incr;
  return prev;
}

// newlib stubs (we have no filesystem); printf needs a few of these present.
int _close(int f){ (void)f; return -1; }
int _fstat(int f, struct stat* st){ (void)f; st->st_mode = S_IFCHR; return 0; }
int _isatty(int f){ (void)f; return 1; }
int _lseek(int f, int p, int w){ (void)f; (void)p; (void)w; return 0; }
int _read(int f, char* p, int l){ (void)f; (void)p; (void)l; return 0; }
void _exit(int c){ (void)c; while(1){ } }
void _kill(int pid, int sig){ (void)pid; (void)sig; }
int _getpid(void){ return 1; }

void poc_run(void);

int main(void)
{
  clock_init();
  uart_init();
  dwt_init();
  poc_run();
  while(1) { }
}
