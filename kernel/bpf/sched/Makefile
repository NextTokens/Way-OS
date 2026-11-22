# SPDX-License-Identifier: GPL-2.0-only
# Invoked by tools/build-bpf.sh after the in-tree sched_ext Makefile.
.DEFAULT_GOAL := all
.DELETE_ON_ERROR:
INC := $(OUT)/build/include
OBJ := $(OUT)/build/obj/sched_ext
BIN := $(OUT)/build/bin
SCX := $(SRC)/tools/sched_ext
HEADERS := $(wildcard $(SCX)/include/scx/*.h)
# The C library's multiarch headers follow the selected tool root (WL_TOOLROOT, by the rule
# of tools/toolroot-select.sh): /usr/include/x86_64-linux-gnu under the default one, the tool
# root's own folder under any other. A caller's MULTIARCH_INCLUDE outside a non-default tool
# root's headers is refused.
WL_REPO := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../../..)
SELECTED_INCLUDE := $(shell sh $(WL_REPO)/tools/toolroot-closure.sh --include)
ifeq ($(SELECTED_INCLUDE),)
$(error no C header folder for the selected tool root (sh tools/toolroot-closure.sh --include))
endif
MULTIARCH_INCLUDE ?= $(SELECTED_INCLUDE)/x86_64-linux-gnu
ifneq ($(SELECTED_INCLUDE),/usr/include)
ifeq ($(filter $(SELECTED_INCLUDE)/%,$(abspath $(MULTIARCH_INCLUDE))),)
$(error MULTIARCH_INCLUDE $(MULTIARCH_INCLUDE) lies outside the selected tool root's headers $(SELECTED_INCLUDE))
endif
# Physically (links and '..' followed), by the helper's --inside rule.
ifneq ($(shell sh $(WL_REPO)/tools/toolroot-closure.sh --inside '$(MULTIARCH_INCLUDE)' >/dev/null 2>&1 && echo inside),inside)
$(error MULTIARCH_INCLUDE $(MULTIARCH_INCLUDE) is missing or resolves outside the selected tool root (links followed))
endif
endif
BPF_FLAGS := -g -O2 -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 \
	-I$(INC) -I$(SCX)/include -I$(SCX)/include/bpf-compat \
	-I$(SRC)/tools/include/uapi -I$(SRC)/include \
	-idirafter $(MULTIARCH_INCLUDE) -fms-extensions \
	-Wall -Werror -Wno-microsoft-anon-tag -Wno-compare-distinct-pointer-types \
	-fdebug-prefix-map=$(CURDIR)=.
USER_FLAGS := -O2 -g -Wall -Wextra -Werror -Wno-unused-parameter \
	-I$(INC) -I$(SCX)/include -I$(SRC)/tools/include -I$(SRC)/tools/include/uapi \
	-fdebug-prefix-map=$(CURDIR)=.
LIBS := $(OUT)/build/obj/libbpf/libbpf.a -lelf -lz -lzstd -lpthread
# The loaders' link: static by default; tools/build-bpf.sh passes STATIC= under a
# non-default tool root (a dynamic link against its guest runtime).
STATIC ?= -static
all: $(BIN)/scx_way
ifeq ($(TEST),1)
all: $(OUT)/build/test-bin/scx_broken
endif
$(OBJ)/scx_way.bpf.o: kernel/bpf/sched/scx_way.bpf.c kernel/bpf/sched/way.h $(INC)/vmlinux.h $(HEADERS)
	$(CLANG) $(BPF_FLAGS) -c $< -o $@
$(INC)/scx_way.bpf.skel.h: $(OBJ)/scx_way.bpf.o
	$(BPFTOOL) gen skeleton $< name scx_way > $@
$(BIN)/scx_way: kernel/bpf/sched/scx_way.c kernel/bpf/sched/way.h $(INC)/scx_way.bpf.skel.h
	$(CC) $(USER_FLAGS) $(STATIC) $< $(LIBS) -o $@
$(OBJ)/scx_broken.bpf.o: tests/way-sched/scx_broken.bpf.c $(INC)/vmlinux.h $(HEADERS)
	$(CLANG) $(BPF_FLAGS) -c $< -o $@
$(INC)/scx_broken.bpf.skel.h: $(OBJ)/scx_broken.bpf.o
	$(BPFTOOL) gen skeleton $< name scx_broken > $@
$(OUT)/build/test-bin/scx_broken: tests/way-sched/scx_broken.c $(INC)/scx_broken.bpf.skel.h
	mkdir -p $(OUT)/build/test-bin
	$(CC) $(USER_FLAGS) $(STATIC) $< $(LIBS) -o $@
