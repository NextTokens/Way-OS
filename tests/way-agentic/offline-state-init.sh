#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Focused offline Debian factory state-init and first-load transition regression.
set -eu
umask 022

WL=$(cd -- "${0%"${0##*/}"}../.." && pwd && echo .); WL=${WL%?}; WL=${WL%?}
tmp_root=${TMPDIR:-$WL/local/tmp/way-agentic}
mkdir -p "$tmp_root"
tmp_root=$(cd -- "$tmp_root" && pwd && echo .); tmp_root=${tmp_root%?}; tmp_root=${tmp_root%?}
work=$(mktemp -d "$tmp_root/offline-state-init.XXXXXX")
cleanup() {
    rm -rf "$work"
}
trap cleanup EXIT
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM
mkdir -p "$work/scratch" "$work/build" "$work/src"

fail() {
    printf 'offline-state-init: %s\n' "$*" >&2
    exit 1
}

check_ledger() {
    file=$1
    expected_boot=$2
    [ "$(stat -c %a "$file")" = 600 ] || fail "unexpected mode on $file"
    [ "$(sed -n '1p' "$file")" = WAYRATE1 ] || fail "bad header in $file"
    [ "$(sed -n '2p' "$file")" = "boot $expected_boot" ] || fail "unexpected boot line in $file"
    expected_sum=$(sed '$d' "$file" | sha256sum | cut -d' ' -f1)
    [ "$(tail -n 1 "$file")" = "sha256 $expected_sum" ] || fail "checksum mismatch in $file"
}

check_unused_triggers() {
    file=$1
    out=$2
    sed '1,2d;$d' "$file" >"$out"
    count=$(wc -l <"$out")
    [ "$count" -eq 3 ] || fail "expected 3 trigger rows in $file, got $count"
    if grep -qvE '^trigger [A-Za-z0-9_-]+ - -$' "$out"; then
        fail "non-empty trigger state in $file"
    fi
}

expect_untouched() {
    dir=$1
    shift
    cp "$dir/rates.v1" "$work/snap"
    inode=$(stat -c %i "$dir/rates.v1")
    if WAY_AGENTIC_STATE_DIR=$dir "$@" 2>"$work/err"; then
        fail "expected refusal in $dir"
    fi
    grep -Fq 'rate state already exists' "$work/err" || fail "missing refusal reason in $dir"
    cmp -s "$work/snap" "$dir/rates.v1" || fail "state contents changed in $dir"
    [ "$(stat -c %i "$dir/rates.v1")" = "$inode" ] || fail "state inode changed in $dir"
}

way_agentic=$(
    WL_AGENTIC_SCRATCH=$work/scratch WL_AGENTIC_OUT=$work/build \
        sh "$WL/services/agentic/build.sh" plain
)

# Exercise State::provision(..., true) and State::open(...) directly on temporary
# state: CLI --image is restricted to root in the Debian image installer, and
# State::open verifies first-boot transition without starting a loop or handler.
cat >"$work/src/state_probe.rs" <<EOF
#![allow(dead_code)]
#[path = "$WL/services/agentic/config.rs"]
mod config;
#[path = "$WL/services/agentic/state.rs"]
mod state;

use std::{env, fs, path::Path, process};

extern "C" {
    fn geteuid() -> u32;
    fn ag_now() -> u64;
}

fn load_triggers(dir: &Path) -> config::Result<Vec<config::Trigger>> {
    let owner = unsafe { geteuid() };
    let mut paths: Vec<_> = fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    paths.sort();
    let triggers: Vec<_> = paths
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "trigger"))
        .map(|p| config::Trigger::load(&p, owner))
        .collect::<config::Result<_>>()?;
    if triggers.is_empty() {
        return Err("no triggers configured".into());
    }
    Ok(triggers)
}

fn run() -> config::Result<()> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        return Err("usage: state-probe provision|open DIR".into());
    }
    let triggers = load_triggers(Path::new(&args[2]))?;
    match args[1].as_str() {
        "provision" => state::State::provision(&triggers, true),
        "open" => {
            let (_state, err) = state::State::open(&triggers, unsafe { ag_now() });
            match err {
                Some(e) => Err(e),
                None => Ok(()),
            }
        }
        _ => Err("usage: state-probe provision|open DIR".into()),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        process::exit(1);
    }
}
EOF

state_probe=$work/build/bin/state-probe
(
    export TMPDIR=$work/scratch
    . "$WL/env.sh"
    . "$WL/tools/toolroot-select.sh"
    rustflags="-Dwarnings $(sh "$WL/services/compat/buildflags.sh" rust "$WL" "$work/build" /build/agentic)"
    toolroot_sh "$WL/tools/toolroot-bin/rustc" --edition=2021 $rustflags \
        "$work/src/state_probe.rs" -L "$work/build" -l static=agentic-plain \
        -o "$state_probe"
)

install -d -m 700 "$work/etc" "$work/denied" "$work/factory-a" "$work/factory-b" "$work/live"
install -m 644 "$WL/services/agentic/examples/"* "$work/etc/"

host_boot=$(tr -d '\r\n' < /proc/sys/kernel/random/boot_id)
printf '%s\n' "$host_boot" | grep -Eq '^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$' ||
    fail "unexpected host boot_id: $host_boot"

if WAY_AGENTIC_STATE_DIR=$work/denied "$way_agentic" state-init "$work/etc" --image 2>"$work/err"; then
    fail "CLI --image succeeded outside Debian image installer"
fi
grep -Fq 'factory provisioning requires the Debian image installer' "$work/err" ||
    fail "unexpected CLI --image refusal"
[ ! -e "$work/denied/rates.v1" ] || fail "refused CLI --image created rates.v1"

WAY_AGENTIC_STATE_DIR=$work/factory-a "$state_probe" provision "$work/etc"
WAY_AGENTIC_STATE_DIR=$work/factory-b "$state_probe" provision "$work/etc"
cmp -s "$work/factory-a/rates.v1" "$work/factory-b/rates.v1" || fail "virgin factory files differ"
check_ledger "$work/factory-a/rates.v1" unbooted-image
check_ledger "$work/factory-b/rates.v1" unbooted-image
check_unused_triggers "$work/factory-a/rates.v1" "$work/factory.triggers"
if grep -Fq -- "$host_boot" "$work/factory-a/rates.v1"; then
    fail "host boot_id leaked into factory state"
fi

WAY_AGENTIC_STATE_DIR=$work/live "$way_agentic" state-init "$work/etc"
check_ledger "$work/live/rates.v1" "$host_boot"
if cmp -s "$work/factory-a/rates.v1" "$work/live/rates.v1"; then
    fail "factory state matched live state"
fi
check_unused_triggers "$work/live/rates.v1" "$work/live.triggers"
cmp -s "$work/factory.triggers" "$work/live.triggers" || fail "factory and live trigger rows differ"

expect_untouched "$work/factory-a" "$state_probe" provision "$work/etc"
expect_untouched "$work/factory-a" "$way_agentic" state-init "$work/etc"
expect_untouched "$work/live" "$way_agentic" state-init "$work/etc"
expect_untouched "$work/live" "$state_probe" provision "$work/etc"

WAY_AGENTIC_STATE_DIR=$work/factory-b "$state_probe" open "$work/etc"
check_ledger "$work/factory-b/rates.v1" "$host_boot"
check_unused_triggers "$work/factory-b/rates.v1" "$work/opened.triggers"
cmp -s "$work/factory.triggers" "$work/opened.triggers" || fail "first load altered unused trigger rows"
cmp -s "$work/live/rates.v1" "$work/factory-b/rates.v1" || fail "first load ledger differs from live state-init"
expect_untouched "$work/factory-b" "$way_agentic" state-init "$work/etc"

factory_sha=$(sha256sum "$work/factory-a/rates.v1" | cut -d' ' -f1)
opened_sha=$(sha256sum "$work/factory-b/rates.v1" | cut -d' ' -f1)
triggers=$(wc -l <"$work/factory.triggers")
printf 'PASS offline-state-init (factory_sha256=%s opened_sha256=%s triggers=%s)\n' \
    "$factory_sha" "$opened_sha" "$triggers"
