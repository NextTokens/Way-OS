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
include compat/compilers.mk
CC ?= cc
AR ?= ar
CFLAGS ?=
# Compile and link properties: services/compat/buildflags.sh, the one place they are written.
$(foreach v,CC AR CFLAGS CPPFLAGS LDFLAGS EXTRA_CFLAGS,$(if $(filter environment%,$(origin $(v))),$(error $(v) is read from the command line only, not from the environment)))
override WAY_FLAGS := sh $(abspath compat/buildflags.sh)
override WAY_CFLAGS := $(shell $(WAY_FLAGS) c-exe $(abspath ..) $(abspath $(OUT_ROOT)) /build/ask)
ifneq ($(.SHELLSTATUS),0)
$(error services/compat/buildflags.sh c-exe failed)
endif
override WAY_LDFLAGS := $(shell $(WAY_FLAGS) ld-pie)
ifneq ($(.SHELLSTATUS),0)
$(error services/compat/buildflags.sh ld-pie failed)
endif
ALL_CFLAGS := -std=gnu11 -Wall -Wextra $(WAY_CFLAGS) $(CFLAGS) $(SANFLAGS) $(MOCKFLAGS) $(EXTRA_CFLAGS) -MMD -MP
$(OUT)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
$(OUT)/lib/libwaycompat.a: $(addprefix $(OUT)/obj/,compat/way_ipc.o compat/way_proc.o)
	@mkdir -p $(dir $@)
	$(AR) rcs $@ $^
LINK = @mkdir -p $(dir $@); echo "link $@"; $(CC) $(ALL_CFLAGS) $(WAY_LDFLAGS) $(LDFLAGS) -o $@ $^
include broker/targets.mk
-include $(OUT)/obj/compat/way_ipc.d $(OUT)/obj/compat/way_proc.d
