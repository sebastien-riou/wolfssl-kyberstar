/* app.h -- attacker application API shared between main.c (bring-up) and attacker.c (attack).
 * Two-board ML-KEM timing attack: this U5A5 is the SPI master that crafts chosen ciphertexts,
 * sends them to the F207 victim, times its decapsulation, and recovers the victim's key. */
#ifndef APP_H
#define APP_H

#include <stdint.h>

/* Raw ST-LINK VCP helpers (defined in main.c, USART1 @ 115200 via BSP COM1). */
void     uart_tx(const void *buf, uint32_t n);
void     uart_rx(void *buf, uint32_t n);
int      uart_rx_ready(void);   /* non-blocking: 1 if a VCP byte is waiting (drains it) */
void     uart_puts(const char *s);
void     uart_tx_u32(uint32_t v);

/* DWT free-running cycle counter (defined in main.c). */
uint32_t dwt_now(void);
extern uint32_t g_dwt_overhead;

/* Entry point for the attack (defined in attacker.c); never returns. */
void attacker_run(void);

#endif /* APP_H */
