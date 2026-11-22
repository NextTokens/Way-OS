ifeq ($(BACKEND),kernel)
include kernel.mk
else
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The services that run next to the kernel: the consent plane (agentd), its
# prompt (wayconsent), the action gate (wayagent) and its client.
#
#   make            build into ../local/build/way-services/plain
#   make SAN=1      the same with the address and undefined-behaviour
#                   sanitizers, into ../local/build/way-services/san
#   make clean      remove both
#
# Nothing is installed and nothing outside the build directory is written.
# The tests live in ../tests/way-services and are built from there.

OUT_ROOT ?= ../local/build/way-services
ifeq ($(SAN),1)
VARIANT  := san
SANFLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
else
VARIANT  := plain
SANFLAGS :=
endif
OUT := $(OUT_ROOT)/$(VARIANT)

include compat/compilers.mk
CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O2 -g
REPRO_HOME_CFLAGS :=
ifneq ($(strip $(HOME)),)
ifneq ($(HOME),/)
REPRO_HOME_CFLAGS := -ffile-prefix-map=$(HOME)=/home/build
endif
endif
override REPRO_CFLAGS := $(REPRO_HOME_CFLAGS) -ffile-prefix-map=$(abspath ..)=/waylinux -ffile-prefix-map=$(abspath $(OUT_ROOT))=/build/services
ALL_CFLAGS := -std=gnu11 -Wall -Wextra $(CFLAGS) $(REPRO_CFLAGS) $(SANFLAGS) $(EXTRA_CFLAGS) -MMD -MP -DWAY_STANDIN_WIRE

COMPAT  := compat/way_ipc.o compat/way_proc.o
# What answers for the kernel until the kernel does (see docs/interfaces).
STUBS   := compat/way_rights_stub.o compat/way_audit_file.o compat/way_ticket_stub.o
CONSENT := consent/consent_plane.o consent/prompt_rules.o
GATE    := gate/gate.o gate/verb_registry.o gate/verb_handlers.o
MAINS   := consent/agentd.o consent/wayconsent.o gate/wayagent.o \
           gate/wayagent_cli.o gate/restart_executor_unattached.o \
           tools/way_session.o

LIBS := $(OUT)/lib/libwaygate.a $(OUT)/lib/libwayconsent.a \
        $(OUT)/lib/libwaystub.a $(OUT)/lib/libwaycompat.a
BINS := $(addprefix $(OUT)/bin/,agentd wayconsent wayagent wayagent-cli way-session)
OBJS := $(addprefix $(OUT)/obj/,$(COMPAT) $(STUBS) $(CONSENT) $(GATE) $(MAINS))

all: $(LIBS) $(BINS)

$(OUT)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

$(OUT)/lib/libwaycompat.a: $(addprefix $(OUT)/obj/,$(COMPAT))
$(OUT)/lib/libwaystub.a: $(addprefix $(OUT)/obj/,$(STUBS))
$(OUT)/lib/libwayconsent.a: $(addprefix $(OUT)/obj/,$(CONSENT))
$(OUT)/lib/libwaygate.a: $(addprefix $(OUT)/obj/,$(GATE))
$(OUT)/lib/%.a:
	@mkdir -p $(dir $@)
	rm -f $@
	$(AR) rcs $@ $^

LINK = @mkdir -p $(dir $@); echo "link $@"; $(CC) $(ALL_CFLAGS) -o $@ $^

$(OUT)/bin/agentd: $(OUT)/obj/consent/agentd.o $(LIBS)
	$(LINK)
$(OUT)/bin/wayconsent: $(OUT)/obj/consent/wayconsent.o $(LIBS)
	$(LINK)
$(OUT)/bin/wayagent: $(OUT)/obj/gate/wayagent.o \
                     $(OUT)/obj/gate/restart_executor_unattached.o $(LIBS)
	$(LINK)
$(OUT)/bin/wayagent-cli: $(OUT)/obj/gate/wayagent_cli.o $(LIBS)
	$(LINK)
$(OUT)/bin/way-session: $(OUT)/obj/tools/way_session.o $(LIBS)
	$(LINK)

clean:
	rm -rf $(OUT_ROOT)/plain $(OUT_ROOT)/san

.PHONY: all clean
-include $(OBJS:.o=.d)

endif

