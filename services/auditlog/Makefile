# SPDX-License-Identifier: GPL-3.0-or-later
ROOT := $(abspath ../..)
OUT ?= $(ROOT)/local/build/way-auditlog
KERNEL_SRC ?= $(ROOT)/linux
RUSTC ?= rustc
RUSTFLAGS ?=
CFLAGS := -O2 -g -Wall -Wextra -Werror
OPENSSL_ROOT := $(ROOT)/local/toolroot/usr
CRYPTO := $(ROOT)/local/toolroot/usr/lib/x86_64-linux-gnu/libcrypto.a
override REPRO_HOME_CFLAGS :=
override REPRO_HOME_RUSTFLAGS :=
ifneq ($(strip $(HOME)),)
ifneq ($(HOME),/)
override REPRO_HOME_CFLAGS := -ffile-prefix-map=$(HOME)=/home/build
override REPRO_HOME_RUSTFLAGS := --remap-path-prefix=$(HOME)=/home/build
endif
endif
override REPRO_CFLAGS := $(REPRO_HOME_CFLAGS) -ffile-prefix-map=$(ROOT)=/waylinux -ffile-prefix-map=$(abspath $(OUT))=/build/auditlog
override REPRO_RUSTFLAGS := $(REPRO_HOME_RUSTFLAGS) --remap-path-prefix=$(ROOT)=/waylinux --remap-path-prefix=$(abspath $(OUT))=/build/auditlog
ifneq ($(findstring remap-path-,$(RUSTFLAGS)),)
$(error RUSTFLAGS must not override the build path remapping)
endif
all: $(OUT)/way-auditlog
test: $(OUT)/libauditlog.a $(CRYPTO)
	$(RUSTC) --test --edition=2021 -D warnings -C target-feature=+crt-static $(RUSTFLAGS) $(REPRO_RUSTFLAGS) -L native=$(OUT) -l static=auditlog -L native=$(dir $(CRYPTO)) -l static=crypto -l static=z -l static=zstd -l static=jitterentropy main.rs -o $(OUT)/auditlog-tests
	$(OUT)/auditlog-tests
$(OUT)/include/linux/way.h: $(KERNEL_SRC)/include/uapi/linux/way.h
	mkdir -p $(OUT)/include/linux
	cp $< $@
	cp $(KERNEL_SRC)/include/uapi/linux/lsm.h $(OUT)/include/linux/
$(OUT)/platform.o: platform.c $(OUT)/include/linux/way.h
	$(CC) $(CFLAGS) $(REPRO_CFLAGS) -I$(OUT)/include -c $< -o $@
$(OUT)/quote.o: quote.c
	$(CC) $(CFLAGS) -Wno-deprecated-declarations $(REPRO_CFLAGS) -I$(OPENSSL_ROOT)/include -I$(OPENSSL_ROOT)/include/x86_64-linux-gnu -c $< -o $@
$(OUT)/sha256.o: ../compat/sha256.c ../compat/sha256.h
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(REPRO_CFLAGS) -c $< -o $@
$(OUT)/libauditlog.a: $(OUT)/platform.o $(OUT)/sha256.o $(OUT)/quote.o
	$(AR) rcs $@ $^
$(OUT)/way-auditlog: main.rs journal.rs verify.rs collect.rs measured.rs $(OUT)/libauditlog.a $(CRYPTO)
	$(RUSTC) --edition=2021 -D warnings -O -g -C target-feature=+crt-static $(RUSTFLAGS) $(REPRO_RUSTFLAGS) -L native=$(OUT) -l static=auditlog -L native=$(dir $(CRYPTO)) -l static=crypto -l static=z -l static=zstd -l static=jitterentropy main.rs -o $@
.PHONY: all test
