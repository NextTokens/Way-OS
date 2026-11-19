# SPDX-License-Identifier: GPL-3.0-or-later
# Run from services/: make -C services -f broker/Makefile [SAN=1]
# This unit has separate outputs so the gate's concurrent build cannot replace it.
.DEFAULT_GOAL := way-ask
OUT_ROOT ?= ../local/build/way-ask
ifeq ($(SAN),1)
VARIANT := san
SANFLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
else
VARIANT := plain
endif
ifeq ($(TEST_MOCK),1)
MOCKFLAGS := -DWAY_ASK_TEST_MOCK
else
ifeq ($(SAN),1)
VARIANT := product-san
else
VARIANT := product
endif
endif
OUT := $(OUT_ROOT)/$(VARIANT)
CC ?= cc
AR ?= ar
CFLAGS ?= -O2 -g
REPRO_HOME_CFLAGS :=
ifneq ($(strip $(HOME)),)
ifneq ($(HOME),/)
REPRO_HOME_CFLAGS := -ffile-prefix-map=$(HOME)=/home/build
endif
endif
override REPRO_CFLAGS := $(REPRO_HOME_CFLAGS) -ffile-prefix-map=$(abspath ..)=/waylinux -ffile-prefix-map=$(abspath $(OUT_ROOT))=/build/ask
ALL_CFLAGS := -std=gnu11 -Wall -Wextra $(CFLAGS) $(REPRO_CFLAGS) $(SANFLAGS) $(MOCKFLAGS) $(EXTRA_CFLAGS) -MMD -MP
$(OUT)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
$(OUT)/lib/libwaycompat.a: $(addprefix $(OUT)/obj/,compat/way_ipc.o compat/way_proc.o)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^
LINK = @mkdir -p $(dir $@); echo "link $@"; $(CC) $(ALL_CFLAGS) -o $@ $^
include broker/targets.mk
-include $(OUT)/obj/compat/way_ipc.d $(OUT)/obj/compat/way_proc.d
