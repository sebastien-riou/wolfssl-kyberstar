# PoC for the wolfSSL ML-KEM compression UMULL timing report. Target: NUCLEO-F207ZG (STM32F207ZG, Cortex-M3).
# Links against a cross-built wolfCrypt 5.9.4 with ML-KEM enabled. See README.md.
#
#   ./setup   # builds wolfCrypt into ./wolfssl-build
#   make      # links against ./wolfssl-build by default
#   ./flash
#
# WOLFSSL_BUILD must contain lib/libwolfssl.a and include/. './setup' produces exactly that in ./wolfssl-build;
# override it to use a wolfCrypt built elsewhere (e.g. the fork's build/cortex-m3-small).

TARGET      = poc-mlkem-umull-m3
TOOLCHAIN  ?= arm-none-eabi
CC          = $(TOOLCHAIN)-gcc
OBJCOPY     = $(TOOLCHAIN)-objcopy
SIZE        = $(TOOLCHAIN)-size

WOLFSSL_BUILD ?= wolfssl-build
ifeq ($(wildcard $(WOLFSSL_BUILD)/lib/libwolfssl.a),)
ifneq ($(MAKECMDGOALS),clean)
$(error wolfCrypt not found in '$(WOLFSSL_BUILD)'. Run ./setup first, or set WOLFSSL_BUILD to a cortex-m3 wolfCrypt build with lib/libwolfssl.a and include/ -- see README.md)
endif
endif

CPU    = -mcpu=cortex-m3 -mthumb
CFLAGS = $(CPU) -Os -g -ffunction-sections -fdata-sections -Wall -Wextra \
         -DWOLFSSL_BUILD_NAME=\"$(WOLFSSL_BUILD)\" \
         -I$(WOLFSSL_BUILD)/include -I.
# 'make CToggle=1' runs the board at the reset-default 16 MHz HSI instead of the 120 MHz PLL (bsp.c default).
ifdef CToggle
CFLAGS += -DPOC_USE_HSE_120=0
endif
LDSCRIPT = STM32F207XX_FLASH.ld
LDFLAGS  = $(CPU) --specs=nano.specs --specs=nosys.specs -T$(LDSCRIPT) \
           -Wl,--gc-sections -Wl,-Map=$(TARGET).map,--cref \
           -L$(WOLFSSL_BUILD)/lib

CSRC   = poc.c bsp.c
ASRC   = startup_stm32f207xx.s
OBJ    = $(CSRC:.c=.o) $(ASRC:.s=.o)

# Force a full rebuild when WOLFSSL_BUILD changes (e.g. switching original <-> patched). Otherwise the
# unchanged .o files keep the previous -DWOLFSSL_BUILD_NAME and headers, and the stale .elf may not relink,
# so you silently keep the old library. Compares the current value to the last build's and cleans on change.
STAMP := .wolfssl_build.last
IGNORE := $(shell [ "`cat $(STAMP) 2>/dev/null`" = "$(WOLFSSL_BUILD)" ] || { rm -f $(OBJ) $(TARGET).elf $(TARGET).bin; printf '%s' "$(WOLFSSL_BUILD)" > $(STAMP); })

all: $(TARGET).bin

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

%.o: %.s
	$(CC) $(CPU) -c $< -o $@

# Relink when the linked library changes too (so switching WOLFSSL_BUILD between the original and the
# patched build rebuilds the firmware). When in doubt, 'make clean' first.
$(TARGET).elf: $(OBJ) $(WOLFSSL_BUILD)/lib/libwolfssl.a
	$(CC) $(OBJ) $(LDFLAGS) -lwolfssl -o $@
	$(SIZE) $@

$(TARGET).bin: $(TARGET).elf
	$(OBJCOPY) -O binary $< $@

clean:
	rm -f $(OBJ) $(TARGET).elf $(TARGET).bin $(TARGET).map $(STAMP)

# "distclean" also removes what ./setup produced (both original and patched)
distclean: clean
	rm -rf wolfssl-build wolfssl-5.9.4-stable wolfssl-build-patched wolfssl-5.9.4-stable-patched

.PHONY: all clean distclean
