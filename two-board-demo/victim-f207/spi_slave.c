// spi_slave.c -- SPI3 hardware-NSS slave (register-level, STM32F207).
// Mode 0 (CPOL=0, CPHA=0), 8-bit, MSB-first, hardware NSS input on PA4 (pins set up in bsp_victim.c).
// Polled, blocking: the victim does nothing but serve the attacker, so simple polling is clearest.
//
// NOTE: register-level, not hardware-verified here. The SPI3 base/bitfields are from the F207 RM.
#include "spi_slave.h"

#define REG(a) (*(volatile uint32_t*)(a))
#define RCC_APB1ENR REG(0x40023840u)
#define SPI3_CR1    REG(0x40003C00u)
#define SPI3_CR2    REG(0x40003C04u)
#define SPI3_SR     REG(0x40003C08u)
#define SPI3_DR     REG(0x40003C0Cu)

#define SR_RXNE (1u << 0)
#define SR_TXE  (1u << 1)
#define SR_OVR  (1u << 6)

void spi3_slave_init(void)
{
  RCC_APB1ENR |= (1u << 15);            /* SPI3 clock */
  SPI3_CR1 = 0;                         /* MSTR=0 (slave), CPOL=0, CPHA=0, DFF=0 (8-bit), SSM=0 (HW NSS) */
  SPI3_CR2 = 0;                         /* SSOE=0: NSS is an input in slave mode */
  SPI3_CR1 |= (1u << 6);               /* SPE: enable */
  (void)SPI3_DR; (void)SPI3_SR;         /* clear any stale RXNE/OVR */
}

uint8_t spi_rx_byte(void)
{
  while (!(SPI3_SR & SR_RXNE)) { }
  return (uint8_t)SPI3_DR;
}

void spi_rx(uint8_t *buf, uint32_t n)
{
  for (uint32_t i = 0; i < n; i++) {
    while (!(SPI3_SR & SR_RXNE)) { }
    buf[i] = (uint8_t)SPI3_DR;
  }
}

void spi_tx(const uint8_t *buf, uint32_t n)
{
  /* Preload byte 0 before the master clocks it, then feed the rest on each shift. */
  for (uint32_t i = 0; i < n; i++) {
    while (!(SPI3_SR & SR_TXE)) { }
    SPI3_DR = buf[i];
    while (!(SPI3_SR & SR_RXNE)) { }    /* wait for the byte to be clocked through */
    (void)SPI3_DR;                      /* discard the simultaneously-received byte */
  }
  if (SPI3_SR & SR_OVR) { (void)SPI3_DR; (void)SPI3_SR; }
}
