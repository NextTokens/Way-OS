# SPDX-License-Identifier: GPL-3.0-or-later
# Explicit real-device build. The default Makefile still links host stand-ins.
OUT ?= ../local/build/way-services/kernel
KERNEL_SRC ?= ../linux
include compat/compilers.mk
CC ?= cc
CFLAGS ?=
# Compile and link properties: services/compat/buildflags.sh, the one place they are written.
$(foreach v,CC CFLAGS CPPFLAGS LDFLAGS,$(if $(filter environment%,$(origin $(v))),$(error $(v) is read from the command line only, not from the environment)))
override WAY_FLAGS := sh $(abspath compat/buildflags.sh)
override WAY_CFLAGS := $(shell $(WAY_FLAGS) c-exe $(abspath ..) $(abspath $(OUT)) /build/w1)
ifneq ($(.SHELLSTATUS),0)
$(error services/compat/buildflags.sh c-exe failed)
endif
override WAY_LDFLAGS := $(shell $(WAY_FLAGS) ld-static-pie)
ifneq ($(.SHELLSTATUS),0)
$(error services/compat/buildflags.sh ld-static-pie failed)
endif
KFLAGS = -std=gnu11 -Wall -Wextra -Werror $(WAY_CFLAGS) $(CFLAGS) -DWAY_KERNEL -I$(OUT)/include
COMMON = compat/way_ipc.c compat/way_proc.c compat/way_rights_kernel.c \
         compat/way_audit_kernel.c compat/way_ticket_kernel.c compat/sha256.c
PLANE = consent/consent_plane.c consent/prompt_rules.c
GATE = gate/gate.c gate/verb_registry.c gate/verb_handlers.c gate/restart_executor_systemd.c
BINS = agentd wayconsent wayagent wayagent-cli way-session way-launch way-quota-record
HEADERS = $(addprefix $(OUT)/include/linux/,way.h way_consent.h lsm.h landlock.h)
all: $(addprefix $(OUT)/bin/,$(BINS))
$(addprefix $(OUT)/bin/,$(BINS)): $(wildcard compat/*.h consent/*.h gate/*.h)
$(OUT)/include/linux/%.h: $(KERNEL_SRC)/include/uapi/linux/%.h
	@mkdir -p $(dir $@)
	cp $< $@
$(OUT)/bin/agentd: consent/agentd.c $(PLANE) $(COMMON) $(HEADERS)
$(OUT)/bin/wayconsent: consent/wayconsent.c consent/prompt_rules.c $(COMMON) $(HEADERS)
$(OUT)/bin/wayagent: gate/wayagent.c $(GATE) $(COMMON) $(HEADERS)
$(OUT)/bin/wayagent-cli: gate/wayagent_cli.c $(COMMON) $(HEADERS)
$(OUT)/bin/way-session: tools/way_session.c $(COMMON) $(HEADERS)
$(OUT)/bin/way-launch: tools/way_launch.c $(COMMON) $(HEADERS)
$(OUT)/bin/way-quota-record: tools/way_quota_record.c compat/way_audit_kernel.c $(HEADERS)
$(OUT)/bin/%:
	@mkdir -p $(dir $@)
	$(CC) $(KFLAGS) $(WAY_LDFLAGS) $(LDFLAGS) -o $@ $(filter %.c,$^)
.PHONY: all
