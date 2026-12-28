# SPDX-License-Identifier: MIT
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=gnu11
LDFLAGS ?=
LDLIBS ?= -lext2fs -lcom_err -lpthread

BUILD_DIR ?= ../../build/a2251-try
E2FSPROGS_INC ?=
E2FSPROGS_LIB ?=

SRCS := a2251-prep.c a2251-ext4.c a2251-compose.c a2251-wifi.c a2251-seal.c
HDRS := a2251-prep.h sha256.h

ifneq ($(strip $(E2FSPROGS_INC)),)
CPPFLAGS += $(E2FSPROGS_INC)
endif

ifneq ($(strip $(E2FSPROGS_LIB)),)
LDLIBS := $(E2FSPROGS_LIB) -lpthread
endif

.PHONY: all clean

all: $(BUILD_DIR)/a2251-prep

$(BUILD_DIR)/a2251-prep: $(SRCS) $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SRCS) -o $@ $(LDFLAGS) $(LDLIBS)

clean:
	rm -rf $(BUILD_DIR)
