/* USER CODE BEGIN Header */
/**
  ******************************************************************************
  * @file           : main.c
  * @brief          : ATTACKER firmware (NUCLEO-U5A5ZJ-Q) for the two-board ML-KEM
  *                   timing attack over SPI. Holds no key: it crafts chosen
  *                   ciphertexts, sends them to the victim (NUCLEO-F207ZG) over
  *                   SPI3, times the victim's decapsulation, and recovers the
  *                   victim's ML-KEM-512 private key from timing alone.
  ******************************************************************************
  * @attention
  *
  * Hardware bring-up (clocks, power, caches, GPIO) is reused verbatim from the
  * crypto-benchmark-stm32u5 base project (c) STMicroelectronics, BSD-3. The ST
  * CMOX crypto library is removed: this firmware does no crypto, only integer
  * ciphertext crafting + recovery (see attacker.c) and SPI/TIM timing.
  * See ../README.md for the wire protocol and wiring.
  ******************************************************************************
  */
/* USER CODE END Header */
/* Includes ------------------------------------------------------------------*/
#include "main.h"

/* USER CODE BEGIN Includes */
#include <stdint.h>
#include <string.h>
#include "app.h"           /* attacker SPI/TIM timing + ML-KEM key-recovery over the SPI link */
/* USER CODE END Includes */

/* Private variables ---------------------------------------------------------*/
COM_InitTypeDef BspCOMInit;
__IO uint32_t BspButtonState = BUTTON_RELEASED;

DCACHE_HandleTypeDef hdcache1;

/* Private function prototypes -----------------------------------------------*/
void SystemClock_Config(void);
static void SystemPower_Config(void);
static void MX_GPIO_Init(void);
static void MX_ICACHE_Init(void);
static void MX_DCACHE1_Init(void);

/* USER CODE BEGIN 0 */
/*===========================================================================*/
/* DWT cycle counter (free-running), as in crypto-benchmark-stm32u5          */
/*===========================================================================*/
volatile unsigned int *DWT_CYCCNT   = (volatile unsigned int *)0xE0001004;
volatile unsigned int *DWT_CONTROL  = (volatile unsigned int *)0xE0001000;
volatile unsigned int *DWT_LAR      = (volatile unsigned int *)0xE0001FB0;
volatile unsigned int *SCB_DEMCR    = (volatile unsigned int *)0xE000EDFC;

static void EnableTiming(void)
{
  *SCB_DEMCR |= 0x01000000;   /* TRCENA */
  *DWT_LAR    = 0xC5ACCE55;   /* unlock DWT (ignored on parts that do not need it) */
  *DWT_CYCCNT = 0;            /* reset the counter */
  *DWT_CONTROL |= 1;          /* enable CYCCNT */
}

uint32_t dwt_now(void) { return *DWT_CYCCNT; }

/* Cost of two back-to-back counter reads, subtracted from measurements. */
uint32_t g_dwt_overhead = 0;
static uint32_t measure_dwt_overhead(void)
{
  uint32_t best = 0xFFFFFFFFu;
  for (int i = 0; i < 32; i++) {
    uint32_t a = *DWT_CYCCNT;
    uint32_t b = *DWT_CYCCNT;
    uint32_t d = b - a;
    if (d < best) best = d;
  }
  return best;
}

int icache_enabled = 0;
int dcache_enabled = 0;

__attribute__((unused)) static void clear_caches(void)
{
  __HAL_FLASH_PREFETCH_BUFFER_DISABLE();
  HAL_ICACHE_Invalidate();
  HAL_ICACHE_WaitForInvalidateComplete();
  HAL_DCACHE_Invalidate(&hdcache1);
  __HAL_FLASH_PREFETCH_BUFFER_ENABLE();
}

/*===========================================================================*/
/* Raw UART helpers over the ST-LINK VCP (BSP COM1 = USART1, 115200 8N1).     */
/* Non-static: shared with attacker.c via app.h.                             */
/*===========================================================================*/
void uart_tx(const void *buf, uint32_t n)
{
  HAL_UART_Transmit(&hcom_uart[COM1], (uint8_t *)buf, (uint16_t)n, HAL_MAX_DELAY);
}
void uart_rx(void *buf, uint32_t n)
{
  HAL_UART_Receive(&hcom_uart[COM1], (uint8_t *)buf, (uint16_t)n, HAL_MAX_DELAY);
}
/* Non-blocking: returns 1 if a byte is waiting on the VCP (and drains it), else 0.
 * Lets a long recovery run be stopped from the terminal between coefficients. */
int uart_rx_ready(void)
{
  if (__HAL_UART_GET_FLAG(&hcom_uart[COM1], UART_FLAG_RXNE)) {
    (void)hcom_uart[COM1].Instance->RDR;   /* consume so it does not linger for the next menu read */
    return 1;
  }
  return 0;
}
void uart_puts(const char *s) { uart_tx(s, (uint32_t)strlen(s)); }
void uart_tx_u32(uint32_t v)
{
  uint8_t b[4] = { (uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24) };
  uart_tx(b, 4);
}
/* printf retarget -> VCP (attacker prints its results with printf). */
int __io_putchar(int ch) { uint8_t c = (uint8_t)ch; uart_tx(&c, 1); return ch; }
/* USER CODE END 0 */

/**
  * @brief  The application entry point.
  * @retval int
  */
int main(void)
{
  /* MCU Configuration--------------------------------------------------------*/
  HAL_Init();

  SystemPower_Config();
  SystemClock_Config();

  MX_GPIO_Init();
  MX_ICACHE_Init();
  MX_DCACHE1_Init();

  BSP_LED_Init(LED_GREEN);
  BSP_LED_Init(LED_BLUE);
  BSP_LED_Init(LED_RED);
  BSP_PB_Init(BUTTON_USER, BUTTON_MODE_EXTI);

  BspCOMInit.BaudRate   = 115200;
  BspCOMInit.WordLength = COM_WORDLENGTH_8B;
  BspCOMInit.StopBits   = COM_STOPBITS_1;
  BspCOMInit.Parity     = COM_PARITY_NONE;
  BspCOMInit.HwFlowCtl  = COM_HWCONTROL_NONE;
  if (BSP_COM_Init(COM1, &BspCOMInit) != BSP_ERROR_NONE)
  {
    Error_Handler();
  }

  /* USER CODE BEGIN BSP */
  BSP_LED_On(LED_GREEN);
  EnableTiming();
  g_dwt_overhead = measure_dwt_overhead();
  /* USER CODE END BSP */

  attacker_run();   /* SPI master + TIM2 timing + ML-KEM key recovery; never returns */
  return 0;
}

/**
  * @brief System Clock Configuration
  * @retval None
  */
#ifndef ATTACKER_USE_HSE
#define ATTACKER_USE_HSE 1           /* default: HSE crystal -> PLL -> 160 MHz. Set 0 (ATT_HSI) for HSI RC. */
#endif
#ifndef ATTACKER_HSE_HZ
#define ATTACKER_HSE_HZ 16000000u    /* HSE frequency. Set 8000000 if the board is 8 MHz. Default is the
                                        HIGHER value on purpose: a wrong guess then UNDERclocks (80 MHz,
                                        garbled UART) rather than overclocking. */
#endif
#ifndef ATTACKER_HSE_BYPASS
#define ATTACKER_HSE_BYPASS 0        /* 0: real crystal/quartz on OSC_IN/OSC_OUT (RCC_HSE_ON).
                                        1: external clock square-wave on OSC_IN (RCC_HSE_BYPASS). */
#endif
#ifndef ATTACKER_MCO_OUT
#define ATTACKER_MCO_OUT 0           /* 1 (SHARED_CLK): emit HSE/2 = 8 MHz on MCO1 (PA8) to clock the victim,
                                        modelling an app processor that fans its crystal out to the secure
                                        element. Wire PA8 (CN12-23) -> victim OSC_IN/PH0 (CN11-29). */
#endif
#if ATTACKER_MCO_OUT && !ATTACKER_USE_HSE
#error "SHARED_CLK (ATTACKER_MCO_OUT) needs the attacker on HSE (the crystal is the shared source); do not combine with ATT_HSI"
#endif

void SystemClock_Config(void)
{
  RCC_OscInitTypeDef RCC_OscInitStruct = {0};
  RCC_ClkInitTypeDef RCC_ClkInitStruct = {0};

  /** Configure the main internal regulator output voltage
  */
  if (HAL_PWREx_ControlVoltageScaling(PWR_REGULATOR_VOLTAGE_SCALE1) != HAL_OK)
  {
    Error_Handler();
  }

  /** Initializes the CPU, AHB and APB buses clocks
  */
#if ATTACKER_USE_HSE
  /* HSE in bypass = external clock from the ST-LINK MCO (crystal-referenced, low jitter) -> PLL -> 160 MHz.
     PLLN scales to keep VCO = 160 MHz (PLLR=1) for either an 8 or 16 MHz MCO. */
  RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSE;
  RCC_OscInitStruct.HSEState = ATTACKER_HSE_BYPASS ? RCC_HSE_BYPASS : RCC_HSE_ON;  /* ON = real quartz */
  RCC_OscInitStruct.PLL.PLLState = RCC_PLL_ON;
  RCC_OscInitStruct.PLL.PLLSource = RCC_PLLSOURCE_HSE;
  RCC_OscInitStruct.PLL.PLLMBOOST = RCC_PLLMBOOST_DIV1;
  RCC_OscInitStruct.PLL.PLLM = 1;
  RCC_OscInitStruct.PLL.PLLN = (160000000u / ATTACKER_HSE_HZ);  /* 16->10, 8->20; VCO = 160 MHz */
  RCC_OscInitStruct.PLL.PLLP = 8;
  RCC_OscInitStruct.PLL.PLLQ = 2;
  RCC_OscInitStruct.PLL.PLLR = 1;
  RCC_OscInitStruct.PLL.PLLRGE = (ATTACKER_HSE_HZ >= 16000000u) ? RCC_PLLVCIRANGE_1 : RCC_PLLVCIRANGE_0;
  RCC_OscInitStruct.PLL.PLLFRACN = 0;
#else
  RCC_OscInitStruct.OscillatorType = RCC_OSCILLATORTYPE_HSI;
  RCC_OscInitStruct.HSIState = RCC_HSI_ON;
  RCC_OscInitStruct.HSICalibrationValue = RCC_HSICALIBRATION_DEFAULT;
  RCC_OscInitStruct.PLL.PLLState = RCC_PLL_ON;
  RCC_OscInitStruct.PLL.PLLSource = RCC_PLLSOURCE_HSI;
  RCC_OscInitStruct.PLL.PLLMBOOST = RCC_PLLMBOOST_DIV1;
  RCC_OscInitStruct.PLL.PLLM = 1;
  RCC_OscInitStruct.PLL.PLLN = 10;
  RCC_OscInitStruct.PLL.PLLP = 8;
  RCC_OscInitStruct.PLL.PLLQ = 2;
  RCC_OscInitStruct.PLL.PLLR = 1;
  RCC_OscInitStruct.PLL.PLLRGE = RCC_PLLVCIRANGE_1;
  RCC_OscInitStruct.PLL.PLLFRACN = 0;
#endif
  if (HAL_RCC_OscConfig(&RCC_OscInitStruct) != HAL_OK)
  {
    Error_Handler();
  }

  /** Initializes the CPU, AHB and APB buses clocks
  */
  RCC_ClkInitStruct.ClockType = RCC_CLOCKTYPE_HCLK|RCC_CLOCKTYPE_SYSCLK
                              |RCC_CLOCKTYPE_PCLK1|RCC_CLOCKTYPE_PCLK2
                              |RCC_CLOCKTYPE_PCLK3;
  RCC_ClkInitStruct.SYSCLKSource = RCC_SYSCLKSOURCE_PLLCLK;
  RCC_ClkInitStruct.AHBCLKDivider = RCC_SYSCLK_DIV1;
  RCC_ClkInitStruct.APB1CLKDivider = RCC_HCLK_DIV1;
  RCC_ClkInitStruct.APB2CLKDivider = RCC_HCLK_DIV1;
  RCC_ClkInitStruct.APB3CLKDivider = RCC_HCLK_DIV1;

  if (HAL_RCC_ClockConfig(&RCC_ClkInitStruct, FLASH_LATENCY_4) != HAL_OK)
  {
    Error_Handler();
  }

#if ATTACKER_MCO_OUT
  /* Shared-clock model: output HSE/2 = 8 MHz on MCO1 (PA8, AF0) to drive the victim's OSC_IN, so both
     boards run coherently off this board's single crystal (the "app processor clocks the secure element"
     PCB case). HAL_RCC_MCOConfig also sets PA8 as AF push-pull. Wire PA8 (CN12-23) -> victim PH0 (CN11-29). */
  HAL_RCC_MCOConfig(RCC_MCO1, RCC_MCO1SOURCE_HSE, RCC_MCODIV_2);
#endif
}

/**
  * @brief Power Configuration
  * @retval None
  */
static void SystemPower_Config(void)
{
  HAL_PWREx_DisableUCPDDeadBattery();

  if (HAL_PWREx_ConfigSupply(PWR_SMPS_SUPPLY) != HAL_OK)
  {
    Error_Handler();
  }
}

/**
  * @brief DCACHE1 Initialization Function
  */
static void MX_DCACHE1_Init(void)
{
  hdcache1.Instance = DCACHE1;
  hdcache1.Init.ReadBurstType = DCACHE_READ_BURST_WRAP;
  if (HAL_DCACHE_Init(&hdcache1) != HAL_OK)
  {
    Error_Handler();
  }
  dcache_enabled = 1;
}

/**
  * @brief ICACHE Initialization Function
  */
static void MX_ICACHE_Init(void)
{
  if (HAL_ICACHE_ConfigAssociativityMode(ICACHE_1WAY) != HAL_OK)
  {
    Error_Handler();
  }
  if (HAL_ICACHE_Enable() != HAL_OK)
  {
    Error_Handler();
  }
  icache_enabled = 1;
}

/**
  * @brief GPIO Initialization Function
  */
static void MX_GPIO_Init(void)
{
  GPIO_InitTypeDef GPIO_InitStruct = {0};

  /* GPIO Ports Clock Enable */
  __HAL_RCC_GPIOC_CLK_ENABLE();
  __HAL_RCC_GPIOH_CLK_ENABLE();
  __HAL_RCC_GPIOB_CLK_ENABLE();
  __HAL_RCC_GPIOA_CLK_ENABLE();

  HAL_GPIO_WritePin(UCPD_DBn_GPIO_Port, UCPD_DBn_Pin, GPIO_PIN_RESET);

  GPIO_InitStruct.Pin = VBUS_SENSE_Pin;
  GPIO_InitStruct.Mode = GPIO_MODE_ANALOG;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  HAL_GPIO_Init(VBUS_SENSE_GPIO_Port, &GPIO_InitStruct);

  GPIO_InitStruct.Pin = UCPD_FLT_Pin;
  GPIO_InitStruct.Mode = GPIO_MODE_INPUT;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  HAL_GPIO_Init(UCPD_FLT_GPIO_Port, &GPIO_InitStruct);

  GPIO_InitStruct.Pin = GPIO_PIN_15;
  GPIO_InitStruct.Mode = GPIO_MODE_ANALOG;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  HAL_GPIO_Init(GPIOB, &GPIO_InitStruct);

  GPIO_InitStruct.Pin = GPIO_PIN_11|GPIO_PIN_12;
  GPIO_InitStruct.Mode = GPIO_MODE_AF_PP;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  GPIO_InitStruct.Speed = GPIO_SPEED_FREQ_LOW;
  HAL_GPIO_Init(GPIOA, &GPIO_InitStruct);

  GPIO_InitStruct.Pin = GPIO_PIN_15;
  GPIO_InitStruct.Mode = GPIO_MODE_ANALOG;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  HAL_GPIO_Init(GPIOA, &GPIO_InitStruct);

  GPIO_InitStruct.Pin = UCPD_DBn_Pin;
  GPIO_InitStruct.Mode = GPIO_MODE_OUTPUT_PP;
  GPIO_InitStruct.Pull = GPIO_NOPULL;
  GPIO_InitStruct.Speed = GPIO_SPEED_FREQ_LOW;
  HAL_GPIO_Init(UCPD_DBn_GPIO_Port, &GPIO_InitStruct);
}

/**
  * @brief  BSP Push Button callback
  */
void BSP_PB_Callback(Button_TypeDef Button)
{
  if (Button == BUTTON_USER)
  {
    BspButtonState = BUTTON_PRESSED;
  }
}

/**
  * @brief  This function is executed in case of error occurrence.
  */
void Error_Handler(void)
{
  __disable_irq();
  while (1)
  {
  }
}

#ifdef USE_FULL_ASSERT
void assert_failed(uint8_t *file, uint32_t line)
{
}
#endif /* USE_FULL_ASSERT */
