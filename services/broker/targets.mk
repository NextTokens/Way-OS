# SPDX-License-Identifier: GPL-3.0-or-later
# Included by services/broker/Makefile. The distribution development package is unpacked,
# never installed on the host; the distribution supplies runtime libraries.
ASK_ROOT := $(if $(WL_TOOLROOT),$(if $(filter /%,$(WL_TOOLROOT)),$(WL_TOOLROOT),$(abspath ../$(WL_TOOLROOT))),$(abspath ../local/toolroot-debian))
ASK_OBJS := broker/questions.o broker/protocol.o broker/server.o broker/provider_config.o \
            broker/provider_http_json.o broker/json_simple.o \
            broker/local_facts.o broker/broker.o ask/ask.o ask/ai.o
ifeq ($(TEST_MOCK),1)
ASK_OBJS += broker/provider_mock.o
MOCK_OBJ := $(OUT)/obj/broker/provider_mock.o
endif
ASK_COMMON := $(OUT)/obj/broker/questions.o $(OUT)/obj/broker/protocol.o $(OUT)/lib/libwaycompat.a
ASK_SERVER := $(OUT)/obj/broker/server.o
ASK_BINS := $(addprefix $(OUT)/bin/,wayllm-broker way-askd ai)
all: $(ASK_BINS)
# Only the transport and broker initialization need the unpacked curl headers.
$(OUT)/obj/broker/provider_http_json.o: broker/provider_http_json.c
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -I$(ASK_ROOT)/usr/include/$(shell $(CC) -dumpmachine) -c -o $@ $<
$(OUT)/obj/broker/broker.o: broker/broker.c
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -I$(ASK_ROOT)/usr/include/$(shell $(CC) -dumpmachine) -c -o $@ $<
$(OUT)/bin/wayllm-broker: $(addprefix $(OUT)/obj/,broker/broker.o broker/local_facts.o broker/provider_config.o broker/provider_http_json.o broker/json_simple.o) $(MOCK_OBJ) $(ASK_SERVER) $(ASK_COMMON)
	$(LINK) -L$(ASK_ROOT)/usr/lib/$(shell $(CC) -dumpmachine) -Wl,-rpath-link,$(ASK_ROOT)/usr/lib/$(shell $(CC) -dumpmachine) -lcurl
$(OUT)/bin/way-askd: $(OUT)/obj/ask/ask.o $(ASK_SERVER) $(ASK_COMMON)
	$(LINK)
$(OUT)/bin/ai: $(OUT)/obj/ask/ai.o $(ASK_COMMON)
	$(LINK)
.PHONY: way-ask
way-ask: $(ASK_BINS)
-include $(addprefix $(OUT)/obj/,$(ASK_OBJS:.o=.d))
