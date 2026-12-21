// spi_slave.h -- SPI3 hardware-NSS slave for the victim (register-level, F207).
#ifndef SPI_SLAVE_H
#define SPI_SLAVE_H
#include <stdint.h>

void spi3_slave_init(void);                 /* SPI3: slave, mode 0, 8-bit, hardware NSS */
void spi_rx(uint8_t *buf, uint32_t n);      /* receive n bytes (blocks on the master's clock) */
void spi_tx(const uint8_t *buf, uint32_t n);/* send n bytes as the master clocks them out */
uint8_t spi_rx_byte(void);                  /* receive one byte */

#endif /* SPI_SLAVE_H */
