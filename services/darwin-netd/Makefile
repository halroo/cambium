# SPDX-License-Identifier: MIT
CC ?= cc
OUT ?= ../../build/darwin-netd
CPPFLAGS += -idirafter ../../linux/include/uapi
CFLAGS += -std=c11 -O2 -Wall -Wextra -Werror

.PHONY: all
all: $(OUT)/darwin-netd

$(OUT)/darwin-netd: darwin-netd.c ../../linux/include/uapi/linux/macho_wifi.h
	mkdir -p $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) -static $< $(LDFLAGS) -o $@
