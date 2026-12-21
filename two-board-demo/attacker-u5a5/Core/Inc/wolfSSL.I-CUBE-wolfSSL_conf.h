/* Shim for wolfSSL's settings.h.
 *
 * This is a full STM32 HAL project, so it defines USE_HAL_DRIVER globally. wolfSSL's settings.h treats
 * that as "a CubeMX-generated project" and tries to #include this CubeMX config header. We do NOT use
 * CubeMX to configure wolfSSL here: the real configuration is the autotools-generated wolfssl/options.h
 * baked into the Cortex-M33 libwolfssl.a by `(cd ../.. && ./setup m33)`. Pull that in so settings.h sees
 * exactly the feature set the linked library was built with (ML-KEM, SHA3/SHAKE, WC_NO_RNG, ...).
 */
#ifndef WOLFSSL_ICUBE_CONF_SHIM_H
#define WOLFSSL_ICUBE_CONF_SHIM_H
#include <wolfssl/options.h>
#endif /* WOLFSSL_ICUBE_CONF_SHIM_H */
