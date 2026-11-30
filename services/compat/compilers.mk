# SPDX-License-Identifier: GPL-3.0-or-later
# The compilers of a build from a checkout: the selected tool root's, through its wrappers
# (tools/toolroot-bin, which env.sh puts first on PATH; local/toolroot-debian when WL_TOOLROOT is
# unset), whatever PATH holds, so that a bare make never takes the build machine's compiler.
# CC, AR or RUSTC given on the command line wins. The builder guest's staged copy
# (image/guest-build.sh) has no tools/ folder; there the guest's own compilers are named.
WAY_TOOLROOT_BIN := $(patsubst %/cc,%,$(wildcard $(abspath $(dir $(lastword $(MAKEFILE_LIST)))../../tools/toolroot-bin/cc)))
ifneq ($(WAY_TOOLROOT_BIN),)
ifneq ($(filter default undefined,$(origin CC)),)
CC := $(WAY_TOOLROOT_BIN)/cc
endif
ifneq ($(filter default undefined,$(origin AR)),)
AR := $(WAY_TOOLROOT_BIN)/ar
endif
ifneq ($(filter default undefined,$(origin RUSTC)),)
# The Rust wrapper runs on the selected root's own busybox sh (toolroot_sh of
# tools/toolroot-select.sh, decision 23), never the machine's sh: the shell asked once of that rule.
WAY_RUST_SH := $(shell WL='$(abspath $(WAY_TOOLROOT_BIN)/../..)' sh -c '. "$$WL/tools/toolroot-select.sh" && toolroot_sh_busybox && printf "%s %s" "$$toolroot_sh_bin" "$$toolroot_sh_arg"')
RUSTC := $(WAY_RUST_SH) $(WAY_TOOLROOT_BIN)/rustc
endif
endif
