# VICTIM firmware (NUCLEO-F207ZG) for the two-board SPI timing demo.
# Links the unmodified wolfCrypt 5.9.4 built by the repo-root ./setup (cortex-m3).
#   (cd ../../ && ./setup)      # once, builds ../../wolfssl-build
#   make                        # -> victim-f207.bin
#   ./flash                     # (see ../README.md; use the F207 ST-LINK probe index)
#
# Clock (bsp_victim.c): default = HSE 24 MHz via PLL (crystal/MCO, 0 WS, cycle-exact). Overrides:
#   make VIC_HSI=1   -> 16 MHz HSI (RC oscillator, for the clock-source comparison)
#   make HSE120=1    -> 120 MHz HSE (max speed; 3 WS + ART, NOT cycle-exact; experiments only)

TARGET      = victim-f207
TOOLCHAIN  ?= arm-none-eabi
CC          = $(TOOLCHAIN)-gcc
OBJCOPY     = $(TOOLCHAIN)-objcopy
SIZE        = $(TOOLCHAIN)-size

ROOT          = ../..
WOLFSSL_BUILD ?= $(ROOT)/wolfssl-build
ifeq ($(wildcard $(WOLFSSL_BUILD)/lib/libwolfssl.a),)
ifneq ($(MAKECMDGOALS),clean)
$(error wolfCrypt not found in '$(WOLFSSL_BUILD)'. Run '(cd $(ROOT) && ./setup)' first.)
endif
endif

CPU    = -mcpu=cortex-m3 -mthumb
CFLAGS = $(CPU) -Os -g -ffunction-sections -fdata-sections -Wall -Wextra \
         -I$(WOLFSSL_BUILD)/include -I$(ROOT) -I.
ifdef VIC_HSI
CFLAGS += -DVICTIM_USE_HSI=1        # 16 MHz HSI (RC) -- RC-vs-crystal clock comparison
endif
ifdef HSE120
CFLAGS += -DVICTIM_USE_HSE_120=1    # 120 MHz HSE (max speed; not cycle-exact -- experiments only)
endif
LDSCRIPT = $(ROOT)/STM32F207XX_FLASH.ld
LDFLAGS  = $(CPU) --specs=nano.specs --specs=nosys.specs -T$(LDSCRIPT) \
           -Wl,--gc-sections -Wl,-Map=$(TARGET).map,--cref \
           -L$(WOLFSSL_BUILD)/lib

CSRC   = victim.c spi_slave.c bsp_victim.c
ASRC   = $(ROOT)/startup_stm32f207xx.s
OBJ    = $(CSRC:.c=.o) startup_stm32f207xx.o

all: $(TARGET).bin

# Rebuild on compile-flag change (e.g. CToggle: 120 MHz <-> 16 MHz HSI). .build-flags records the
# active CFLAGS and is rewritten only when they change, so every object depends on it and switching
# clock variants forces a rebuild -- plain 'make' would otherwise keep stale objects because only a
# command-line -D changed, not a file timestamp.
$(OBJ): .build-flags
.build-flags: force
	@echo '$(CFLAGS)' | cmp -s - $@ || { echo '$(CFLAGS)' > $@; echo "  compile flags changed -> full rebuild"; }

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

startup_stm32f207xx.o: $(ASRC)
	$(CC) $(CPU) -c $< -o $@

$(TARGET).elf: $(OBJ)
	$(CC) $(OBJ) $(LDFLAGS) -lwolfssl -o $@
	$(SIZE) $@

$(TARGET).bin: $(TARGET).elf
	$(OBJCOPY) -O binary $< $@

clean:
	rm -f $(OBJ) $(TARGET).elf $(TARGET).bin $(TARGET).map .build-flags

.PHONY: all clean force
