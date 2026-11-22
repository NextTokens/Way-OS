# SPDX-License-Identifier: GPL-3.0-or-later
#
# The tests of ../../services: unit tests that compile the ported sources
# against seams this directory plays, and the helper programs of the
# scenarios in run.sh.  Nothing here is part of the services.
#
#   make            build against the plain services build
#   make SAN=1      build against the sanitizer build
#
# run.sh builds and runs everything; this file is its build step.

OUT_ROOT ?= ../../local/build/way-services
ifeq ($(SAN),1)
VARIANT  := san
SANFLAGS := -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=undefined
else
VARIANT  := plain
SANFLAGS :=
endif
SVC := $(OUT_ROOT)/$(VARIANT)
OUT := $(SVC)/tests

include ../../services/compat/compilers.mk
CC      ?= cc
CFLAGS  ?= -O2 -g
ALL_CFLAGS := -std=gnu11 -Wall -Wextra $(CFLAGS) $(SANFLAGS) $(EXTRA_CFLAGS) -DWAY_STANDIN_WIRE

COMPAT := $(SVC)/lib/libwaycompat.a
STUB   := $(SVC)/lib/libwaystub.a
LIBS   := $(SVC)/lib/libwaygate.a $(SVC)/lib/libwayconsent.a $(STUB) $(COMPAT)
SRC    := ../../services

UNITS := t_fsm t_card t_audit_policy t_prompt t_plane t_ipc t_rights
TOOLS := t_rawcall t_raiser wayagent-rec

all: $(addprefix $(OUT)/,$(UNITS) $(TOOLS))

BUILD = @mkdir -p $(dir $@); echo "build $@"; $(CC) $(ALL_CFLAGS) -o $@

# Pure headers: nothing to link.
$(OUT)/t_fsm: unit/t_fsm.c unit/t_common.h $(wildcard $(SRC)/consent/*.h)
	$(BUILD) $<
$(OUT)/t_card: unit/t_card.c unit/t_common.h $(wildcard $(SRC)/consent/*.h)
	$(BUILD) $<
$(OUT)/t_audit_policy: unit/t_audit_policy.c unit/t_common.h $(wildcard $(SRC)/consent/*.h)
	$(BUILD) $<
# The rules and the plane are compiled from source with this test's own
# clock, processes, rights, audit and ticket in place of the real ones.
$(OUT)/t_prompt: unit/t_prompt.c $(SRC)/consent/prompt_rules.c unit/t_common.h $(wildcard $(SRC)/consent/*.h)
	$(BUILD) unit/t_prompt.c $(SRC)/consent/prompt_rules.c
$(OUT)/t_plane: unit/t_plane.c $(SRC)/consent/consent_plane.c unit/t_common.h $(wildcard $(SRC)/consent/*.h $(SRC)/compat/*.h)
	$(BUILD) unit/t_plane.c $(SRC)/consent/consent_plane.c
# The shim and the stand-ins, as built for the services.
$(OUT)/t_ipc: unit/t_ipc.c unit/t_common.h $(COMPAT)
	$(BUILD) $< $(COMPAT)
$(OUT)/t_rights: unit/t_rights.c unit/t_common.h $(STUB) $(COMPAT)
	$(BUILD) $< $(STUB) $(COMPAT)

$(OUT)/t_rawcall: tools/t_rawcall.c $(COMPAT)
	$(BUILD) $< $(COMPAT)
$(OUT)/t_raiser: tools/t_raiser.c $(COMPAT)
	$(BUILD) $< $(COMPAT)
# The gate exactly as built for the service, with the recording executor in
# place of the one that asks a service manager.
$(OUT)/wayagent-rec: tools/restart_executor_record.c $(SVC)/obj/gate/wayagent.o $(LIBS)
	$(BUILD) $(SVC)/obj/gate/wayagent.o tools/restart_executor_record.c $(LIBS)

.PHONY: all
