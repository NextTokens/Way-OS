# SPDX-License-Identifier: GPL-3.0-or-later
ROOT := $(abspath ../..)
OUT ?= $(ROOT)/local/build/way-auditlog
KERNEL_SRC ?= $(ROOT)/linux
RUSTC ?= rustc
RUSTFLAGS ?=
CFLAGS ?=
# The OpenSSL headers and the static libraries the program links (the tool root's on the
# build machine): parameters, given on the command line.
TOOLROOT := $(if $(WL_TOOLROOT),$(if $(filter /%,$(WL_TOOLROOT)),$(WL_TOOLROOT),$(abspath $(ROOT)/$(WL_TOOLROOT))),$(ROOT)/local/toolroot)
OPENSSL_ROOT := $(TOOLROOT)/usr
CRYPTO := $(TOOLROOT)/usr/lib/x86_64-linux-gnu/libcrypto.a
CRYPTO_LIBS := -l static=crypto -l static=z -l static=zstd $(if $(wildcard $(dir $(CRYPTO))libjitterentropy.a),-l static=jitterentropy)
# Compile and link properties: services/compat/buildflags.sh, the one place they are written.
$(foreach v,CC AR RUSTC CFLAGS CPPFLAGS LDFLAGS RUSTFLAGS,$(if $(filter environment%,$(origin $(v))),$(error $(v) is read from the command line only, not from the environment)))
ifneq ($(findstring remap-path-,$(RUSTFLAGS)),)
$(error RUSTFLAGS must not override the build path remapping)
endif
override WAY_FLAGS := sh $(ROOT)/services/compat/buildflags.sh
override WAY_CFLAGS := $(shell $(WAY_FLAGS) c-exe $(ROOT) $(abspath $(OUT)) /build/auditlog)
ifneq ($(.SHELLSTATUS),0)
$(error services/compat/buildflags.sh c-exe failed)
endif
# One flag set per call: make keeps the status of the last call alone.
override WAY_RUSTFLAGS := $(shell $(WAY_FLAGS) rust $(ROOT) $(abspath $(OUT)) /build/auditlog)
ifneq ($(.SHELLSTATUS),0)
$(error services/compat/buildflags.sh rust failed)
endif
override WAY_RUST_STATIC := $(shell $(WAY_FLAGS) rust-static)
ifneq ($(.SHELLSTATUS),0)
$(error services/compat/buildflags.sh rust-static failed)
endif
override C_ALL := $(WAY_CFLAGS) -Wall -Wextra -Werror $(CFLAGS)
override RUST_LINK := -L native=$(OUT) -l static=auditlog -L native=$(dir $(CRYPTO)) $(CRYPTO_LIBS)
all: $(OUT)/way-auditlog
test: $(OUT)/libauditlog.a $(CRYPTO)
	$(RUSTC) --test --edition=2021 -D warnings $(WAY_RUSTFLAGS) $(WAY_RUST_STATIC) $(RUSTFLAGS) $(RUST_LINK) main.rs -o $(OUT)/auditlog-tests
	$(OUT)/auditlog-tests
$(OUT)/include/linux/way.h: $(KERNEL_SRC)/include/uapi/linux/way.h
	mkdir -p $(OUT)/include/linux
	cp $< $@
	cp $(KERNEL_SRC)/include/uapi/linux/lsm.h $(OUT)/include/linux/
$(OUT)/platform.o: platform.c $(OUT)/include/linux/way.h
	$(CC) $(C_ALL) -I$(OUT)/include -c $< -o $@
$(OUT)/quote.o: quote.c
	$(CC) $(C_ALL) -Wno-deprecated-declarations -I$(OPENSSL_ROOT)/include -I$(OPENSSL_ROOT)/include/x86_64-linux-gnu -c $< -o $@
$(OUT)/sha256.o: ../compat/sha256.c ../compat/sha256.h
	mkdir -p $(OUT)
	$(CC) $(C_ALL) -c $< -o $@
$(OUT)/libauditlog.a: $(OUT)/platform.o $(OUT)/sha256.o $(OUT)/quote.o
	$(AR) rcs $@ $^
$(OUT)/way-auditlog: main.rs journal.rs verify.rs collect.rs measured.rs $(OUT)/libauditlog.a $(CRYPTO)
	$(RUSTC) --edition=2021 -D warnings -g $(WAY_RUSTFLAGS) $(WAY_RUST_STATIC) $(RUSTFLAGS) $(RUST_LINK) main.rs -o $@
.PHONY: all test
