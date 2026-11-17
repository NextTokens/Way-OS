// SPDX-License-Identifier: GPL-3.0-or-later
//! Was this boot measured? The evidence `enrol-boot` asks for before it records a digest, and
//! the one sign of an unmeasured boot that a quote alone can show.
//!
//! A digest of boot-chain registers binds a boot only as far as the firmware and the kernel's
//! EFI stub extended them. A firmware that stops measuring leaves registers short: a later boot
//! with the same failure and a different image has the same digest. What is and is not proven
//! by the checks below is in docs/interfaces/way-auditlog.md, "A boot that was not measured".
use crate::{hash, u16at, u32at};

/// The quoted boot-chain registers, in the order of the enrolled digest.
pub const BOOT_PCRS: [u32; 8] = [0, 2, 4, 7, 8, 9, 11, 12];
/// Registers a measured UEFI boot of a Way image always extends: the firmware puts at least a
/// separator in each of 0 to 7, and the kernel's stub measures command line and initrd into 9.
/// 8, 11 and 12 can stay at reset on a valid path (no GRUB, no UKI, an embedded command line).
pub const ALWAYS_MEASURED: [u32; 5] = [0, 2, 4, 7, 9];
/// Registers only firmware-time code extends: the event log must reproduce them exactly.
/// 11 and 12 may gain later measurements from user space, which the firmware log cannot hold.
const REPLAYED: [u32; 6] = [0, 2, 4, 7, 8, 9];
/// linux/drivers/firmware/efi/libstub/efistub.h: the stub's two EV_EVENT_TAG events in PCR 9.
const STUB_EVENTS: [(u32, &str); 2] = [(0x8f3b_22ed, "command line"), (0x8f3b_22ec, "initrd")];
const EV_NO_ACTION: u32 = 3;
const EV_EVENT_TAG: u32 = 6;
const SHA256: u16 = 0x000b;
pub const MAX_EVENT_LOG: usize = 1 << 20;

/// First always-measured register that a quote's PCR set shows at its reset value.
/// `values` holds the selected registers of `mask` in ascending order, 32 bytes each.
pub fn reset_register(mask: u32, values: &[u8]) -> Option<u32> {
    if values.len() != mask.count_ones() as usize * 32 { return None; }
    ALWAYS_MEASURED.into_iter().find(|&index| {
        let at = (mask & ((1u32 << index) - 1)).count_ones() as usize * 32;
        mask & (1 << index) != 0 && values[at..at + 32] == [0; 32]
    })
}

struct Event<'a> { pcr: u32, kind: u32, digest: Option<&'a [u8]>, data: &'a [u8] }

fn take<'a>(log: &'a [u8], at: &mut usize, len: usize) -> Result<&'a [u8], String> {
    let end = at.checked_add(len).filter(|&end| end <= log.len())
        .ok_or_else(|| format!("firmware event log is cut short at byte {}", *at))?;
    let part = &log[*at..end];
    *at = end;
    Ok(part)
}

/// TCG PC Client Platform Firmware Profile, crypto-agile log: one TCG_PCR_EVENT naming the
/// digest algorithms ("Spec ID Event03"), then TCG_PCR_EVENT2 records to the end.
fn events(log: &[u8]) -> Result<Vec<Event<'_>>, String> {
    if log.is_empty() { return Err("firmware event log is empty".into()); }
    let mut at = 0;
    let header = take(log, &mut at, 32)?;
    let spec = take(log, &mut at, u32at(header, 28) as usize)?;
    if u32at(header, 4) != EV_NO_ACTION || spec.len() < 28 || !spec.starts_with(b"Spec ID Event03\0") {
        return Err("firmware event log is not in the TCG2 format".into());
    }
    let count = u32at(spec, 24) as usize;
    if count == 0 || count > 16 || spec.len() < 28 + count * 4 {
        return Err("firmware event log has a bad algorithm list".into());
    }
    let sizes: Vec<(u16, usize)> = (0..count)
        .map(|i| (u16at(spec, 28 + i * 4), u16at(spec, 30 + i * 4) as usize)).collect();
    if !sizes.contains(&(SHA256, 32)) {
        return Err("firmware event log has no SHA-256 digests".into());
    }
    let mut found = Vec::new();
    while at < log.len() {
        let head = take(log, &mut at, 12)?;
        let (pcr, kind, digests) = (u32at(head, 0), u32at(head, 4), u32at(head, 8) as usize);
        if digests > count { return Err(format!("firmware event log is malformed at byte {at}")); }
        let mut digest = None;
        for _ in 0..digests {
            let alg = u16at(take(log, &mut at, 2)?, 0);
            let size = sizes.iter().find(|entry| entry.0 == alg)
                .ok_or_else(|| format!("firmware event log is malformed at byte {at}"))?.1;
            let value = take(log, &mut at, size)?;
            if alg == SHA256 { digest = Some(value); }
        }
        let size = u32at(take(log, &mut at, 4)?, 0) as usize;
        let data = take(log, &mut at, size)?;
        found.push(Event { pcr, kind, digest, data });
    }
    Ok(found)
}

/// The decision of `enrol-boot`: `pcrs` are the eight boot-chain registers read from the TPM,
/// `log` is the firmware event log the kernel exposes. Each refusal names its evidence.
pub fn evidence(log: &[u8], pcrs: &[u8; 256]) -> Result<(), String> {
    let value = |index: u32| {
        let at = BOOT_PCRS.iter().position(|&pcr| pcr == index).unwrap() * 32;
        &pcrs[at..at + 32]
    };
    // Independent of the log: nothing was ever extended into a register every boot extends.
    if let Some(index) = ALWAYS_MEASURED.into_iter().find(|&index| value(index) == [0; 32]) {
        return Err(format!("boot-chain PCR {index} is at its reset value"));
    }
    let events = events(log)?;
    // The stub measures last, just before the kernel takes over: its events show the
    // firmware still accepted measurements then, and cover the events seen missing.
    for (tag, name) in STUB_EVENTS {
        if !events.iter().any(|e| e.pcr == 9 && e.kind == EV_EVENT_TAG &&
                              e.data.len() >= 8 && u32at(e.data, 0) == tag) {
            return Err(format!("firmware event log lacks the kernel stub's measurement of the {name} (PCR 9)"));
        }
    }
    // The registers hold exactly the logged events: the log describes these values.
    let mut replay = [[0u8; 32]; 24];
    for e in &events {
        if e.kind == EV_NO_ACTION {
            // The one informative event that changes a register: where PCR 0 started.
            if e.pcr == 0 && e.data.len() == 17 && e.data.starts_with(b"StartupLocality\0") {
                replay[0][31] = e.data[16];
            }
            continue;
        }
        let digest = e.digest.filter(|_| e.pcr < 24)
            .ok_or("firmware event log has an event without a register or a SHA-256 digest")?;
        replay[e.pcr as usize] = hash(&replay[e.pcr as usize], digest);
    }
    if let Some(index) = REPLAYED.into_iter().find(|&index| replay[index as usize] != value(index)) {
        return Err(format!("firmware event log does not reproduce PCR {index}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(pcr: u32, kind: u32, digest: [u8; 32], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for word in [pcr, kind, 2] { out.extend_from_slice(&word.to_le_bytes()); }
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&[0x11; 20]);
        out.extend_from_slice(&SHA256.to_le_bytes());
        out.extend_from_slice(&digest);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out
    }
    fn tagged(tag: u32, name: &[u8]) -> Vec<u8> {
        let mut data = tag.to_le_bytes().to_vec();
        data.extend_from_slice(&(name.len() as u32).to_le_bytes());
        data.extend_from_slice(name);
        data
    }
    /// A log shaped like the one a measured Way guest exposes, and the registers it produces.
    fn measured(stub: &[(u32, &[u8])], locality: Option<u8>) -> (Vec<u8>, [u8; 256]) {
        let mut spec = b"Spec ID Event03\0".to_vec();
        spec.extend_from_slice(&[0, 0, 0, 0, 0, 2, 0, 2]);
        spec.extend_from_slice(&2u32.to_le_bytes());
        for (alg, size) in [(4u16, 20u16), (SHA256, 32)] {
            spec.extend_from_slice(&alg.to_le_bytes());
            spec.extend_from_slice(&size.to_le_bytes());
        }
        spec.push(0);
        let mut log = Vec::new();
        for word in [0u32, EV_NO_ACTION] { log.extend_from_slice(&word.to_le_bytes()); }
        log.extend_from_slice(&[0; 20]);
        log.extend_from_slice(&(spec.len() as u32).to_le_bytes());
        log.extend_from_slice(&spec);
        let mut replay = [[0u8; 32]; 24];
        if let Some(value) = locality {
            let mut data = b"StartupLocality\0".to_vec();
            data.push(value);
            log.extend_from_slice(&event(0, EV_NO_ACTION, [0; 32], &data));
            replay[0][31] = value;
        }
        let mut extend = |log: &mut Vec<u8>, pcr: u32, kind: u32, seed: u8, data: &[u8]| {
            log.extend_from_slice(&event(pcr, kind, [seed; 32], data));
            replay[pcr as usize] = hash(&replay[pcr as usize], &[seed; 32]);
        };
        extend(&mut log, 0, 8, 1, b"firmware version");
        extend(&mut log, 7, 0x8000_0001, 2, b"SecureBoot");
        for pcr in 0..8 { extend(&mut log, pcr, 4, 3, &[0; 4]); }
        extend(&mut log, 4, 0x8000_0003, 4, b"loader");
        extend(&mut log, 11, 0xd, 5, b".linux");
        for (i, (tag, name)) in stub.iter().enumerate() {
            extend(&mut log, 9, EV_EVENT_TAG, 6 + i as u8, &tagged(*tag, name));
        }
        extend(&mut log, 5, 0x8000_0007, 9, b"Exit Boot Services Invocation");
        let mut pcrs = [0u8; 256];
        for (at, pcr) in BOOT_PCRS.into_iter().enumerate() {
            pcrs[at * 32..at * 32 + 32].copy_from_slice(&replay[pcr as usize]);
        }
        (log, pcrs)
    }
    const BOTH: [(u32, &[u8]); 2] =
        [(0x8f3b_22ed, b"LOADED_IMAGE::LoadOptions\0"), (0x8f3b_22ec, b"Linux initrd\0")];
    fn refusal(log: &[u8], pcrs: &[u8; 256]) -> String { evidence(log, pcrs).unwrap_err() }

    #[test]
    fn measured_boot_is_accepted_with_and_without_a_startup_locality() {
        let (log, pcrs) = measured(&BOTH, None);
        assert_eq!(evidence(&log, &pcrs), Ok(()));
        // PCR 8 and 12 at reset are a valid path (no GRUB commands, an embedded command line).
        assert_eq!(pcrs[4 * 32..5 * 32], [0; 32]);
        assert_eq!(pcrs[7 * 32..], [0; 32]);
        let (log, pcrs) = measured(&BOTH, Some(3));
        assert_eq!(evidence(&log, &pcrs), Ok(()));
    }

    #[test]
    fn boot_of_2026_11_17_is_refused_with_its_own_reasons() {
        // The firmware stopped measuring: no log was handed over.
        let (_, pcrs) = measured(&BOTH, None);
        assert_eq!(refusal(&[], &pcrs), "firmware event log is empty");
        // The stub's two measurements failed: PCR 9 was never extended.
        let (log, pcrs) = measured(&[], None);
        assert_eq!(pcrs[5 * 32..6 * 32], [0; 32]);
        assert_eq!(refusal(&log, &pcrs), "boot-chain PCR 9 is at its reset value");
        // Nothing at all was measured.
        assert_eq!(refusal(&log, &[0; 256]), "boot-chain PCR 0 is at its reset value");
    }

    #[test]
    fn stub_measurements_must_both_be_in_the_log() {
        // A loader's own PCR 9 events (GRUB measures files there) do not stand in for the stub's.
        for (kept, missing) in [(0, "initrd"), (1, "command line")] {
            let (log, pcrs) = measured(&BOTH[kept..kept + 1], None);
            assert_eq!(refusal(&log, &pcrs), format!(
                "firmware event log lacks the kernel stub's measurement of the {missing} (PCR 9)"));
        }
    }

    #[test]
    fn registers_must_be_what_the_log_describes() {
        let (log, mut pcrs) = measured(&BOTH, None);
        // Root extended PCR 9 by hand after the boot: the log no longer describes it.
        let extended = hash(&pcrs[5 * 32..6 * 32], &[0x77; 32]);
        pcrs[5 * 32..6 * 32].copy_from_slice(&extended);
        assert_eq!(refusal(&log, &pcrs), "firmware event log does not reproduce PCR 9");
        // PCR 11 and 12 may gain later measurements from user space.
        let (log, mut pcrs) = measured(&BOTH, None);
        pcrs[6 * 32..].copy_from_slice(&[0x55; 64]);
        assert_eq!(evidence(&log, &pcrs), Ok(()));
        // A startup locality the registers do not show is a different PCR 0.
        let (log, _) = measured(&BOTH, Some(3));
        let (_, pcrs) = measured(&BOTH, None);
        assert_eq!(refusal(&log, &pcrs), "firmware event log does not reproduce PCR 0");
    }

    #[test]
    fn damaged_logs_are_refused_at_every_cut() {
        let (log, pcrs) = measured(&BOTH, None);
        // Only the last record may go: it extends PCR 5, which is not a boot-chain register.
        let last_record = log.len() - event(5, 0, [0; 32], b"Exit Boot Services Invocation").len();
        for cut in 1..log.len() {
            assert_eq!(evidence(&log[..cut], &pcrs).is_err(), cut != last_record, "cut at {cut}");
        }
        let mut other = log.clone();
        other[32..47].copy_from_slice(b"Spec ID Event02");
        assert_eq!(refusal(&other, &pcrs), "firmware event log is not in the TCG2 format");
        let mut sha1_only = log.clone();
        sha1_only[32 + 32..32 + 34].copy_from_slice(&0x000cu16.to_le_bytes());
        assert_eq!(refusal(&sha1_only, &pcrs), "firmware event log has no SHA-256 digests");
        let mut huge = log;
        let last = huge.len() - 33;
        huge[last..last + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(refusal(&huge, &pcrs).starts_with("firmware event log is cut short"));
    }

    #[test]
    fn quote_shows_a_register_at_reset() {
        let mask = BOOT_PCRS.iter().fold(1u32 << 13, |mask, pcr| mask | 1 << pcr);
        let mut values = [0x31u8; 9 * 32];
        assert_eq!(reset_register(mask, &values), None);
        values[4 * 32..5 * 32].fill(0); // PCR 8: a valid path leaves it at reset
        values[7 * 32..8 * 32].fill(0); // PCR 12 likewise
        assert_eq!(reset_register(mask, &values), None);
        values[5 * 32..6 * 32].fill(0);
        assert_eq!(reset_register(mask, &values), Some(9));
        values[..32].fill(0);
        assert_eq!(reset_register(mask, &values), Some(0));
        // An audit-only quote selects no boot-chain register.
        assert_eq!(reset_register(1 << 13, &[0; 32]), None);
    }
}
