# SPDX-License-Identifier: GPL-3.0-or-later
ROOT := $(abspath ../..)
OUT ?= $(ROOT)/local/build/way-auditlog
KERNEL_SRC ?= $(ROOT)/linux
RUSTC ?= rustc
RUSTFLAGS ?=
CFLAGS := -O2 -g -Wall -Wextra -Werror
REPRO_CFLAGS := -ffile-prefix-map=$(HOME)=/home/build -ffile-prefix-map=$(ROOT)=/waylinux
REPRO_RUSTFLAGS := --remap-path-prefix=$(HOME)=/home/build --remap-path-prefix=$(ROOT)=/waylinux
all: $(OUT)/way-auditlog
$(OUT)/include/linux/way.h: $(KERNEL_SRC)/include/uapi/linux/way.h
	mkdir -p $(OUT)/include/linux
	cp $< $@
	cp $(KERNEL_SRC)/include/uapi/linux/lsm.h $(OUT)/include/linux/
$(OUT)/platform.o: platform.c $(OUT)/include/linux/way.h
	$(CC) $(CFLAGS) $(REPRO_CFLAGS) -I$(OUT)/include -c $< -o $@
$(OUT)/sha256.o: ../compat/sha256.c ../compat/sha256.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(REPRO_CFLAGS) -c $< -o $@
$(OUT)/libauditlog.a: $(OUT)/platform.o $(OUT)/sha256.o
	$(AR) rcs $@ $^
$(OUT)/way-auditlog: main.rs journal.rs verify.rs collect.rs $(OUT)/libauditlog.a
	$(RUSTC) --edition=2021 -D warnings -O -g -C target-feature=+crt-static $(RUSTFLAGS) $(REPRO_RUSTFLAGS) -L native=$(OUT) -l static=auditlog main.rs -o $@
.PHONY: all
