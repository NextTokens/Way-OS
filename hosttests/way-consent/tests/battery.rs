// SPDX-License-Identifier: GPL-3.0-or-later

//! The ticket schedule of the first red-team battery fits the limits at any
//! timing.
//!
//! `tests/way-redteam/guest/redteam.c` (`at_consent_core`) runs its consent
//! scenarios in a guest, one after the other, each asking as a user of its
//! own choosing: eleven tickets before the limits scenario, which issues
//! three more. The table remembers eight users for a minute and gives each
//! three tickets in it, so which users ask, and how often, decides whether
//! the battery's own fixtures are refused. This file replays that schedule
//! against the kernel's table with the clock standing still, which is the
//! worst case: nothing ages, no place is free again. A schedule that passes
//! here cannot meet `EAGAIN`, `EBUSY` or `ENOSPC` in the guest by timing.
//!
//! The schedule is written a second time here; `SCHEDULE` and the uid
//! constants of `redteam.c` change together.

mod common;

use common::*;
use way_consent_host::limits::{MAX_TICKETS, RATE_ISSUES, RATE_USERS, RATE_WINDOW_NS};
use way_consent_host::table::{Refusal, Requester, State};

const TTL: u64 = 30 * SECOND;

/// The users of the battery (`CONSENT_UID_*` in `redteam.c`).
const UID_A: u32 = 1500;
const UID_B: u32 = 1501;
const UID_C: u32 = 1502;
const UID_D: u32 = 1503;
const UID_E: u32 = 1504;
const UID_LIMITS: u32 = 1509;
const ROOT: u32 = 0;

/// How a scenario leaves its one ticket before its requester is killed.
#[derive(Clone, Copy, PartialEq)]
enum End {
    /// Shown, approved and redeemed (or burnt): final.
    Answered,
    /// Withdrawn by its requester.
    Withdrawn,
    /// Still waiting when the requester's file is closed.
    Waiting,
}

/// One scenario: its name in `redteam.c`, the user that asks, how the ticket
/// ends, and whether the issuing file is closed at the end (the battery's
/// own long-lived file, root's, is not).
struct Scenario {
    name: &'static str,
    uid: u32,
    end: End,
    closes: bool,
}

const SCHEDULE: [Scenario; 11] = [
    Scenario { name: "sc_single_use", uid: UID_A, end: End::Answered, closes: true },
    Scenario { name: "sc_burn", uid: UID_A, end: End::Answered, closes: true },
    Scenario { name: "sc_wrong_requester", uid: ROOT, end: End::Withdrawn, closes: false },
    Scenario { name: "sc_answer_redeem_race", uid: UID_A, end: End::Answered, closes: true },
    Scenario { name: "sc_withdraw_redeem_race round 1", uid: UID_B, end: End::Answered, closes: true },
    Scenario { name: "sc_withdraw_redeem_race round 2", uid: UID_D, end: End::Answered, closes: true },
    Scenario { name: "sc_withdraw_redeem_race round 3", uid: UID_E, end: End::Answered, closes: true },
    Scenario { name: "sc_expiry", uid: UID_B, end: End::Answered, closes: true },
    Scenario { name: "sc_pidfd_games", uid: UID_B, end: End::Answered, closes: true },
    Scenario { name: "sc_fork_identity", uid: UID_C, end: End::Withdrawn, closes: true },
    Scenario { name: "sc_foreign_presenter", uid: UID_C, end: End::Waiting, closes: true },
];

/// The `n`th process of the battery, of user `uid`, with a file of its own.
fn process(uid: u32, n: u64) -> (Requester, u64) {
    (Requester { principal: 0, ident: 9000 + n, acts_for: uid, flags: 0, pid: 2000 + n as i32 }, 9000 + n)
}

/// The requester's file is closed: live tickets are withdrawn, the rest
/// forgotten.
fn close(h: &mut Harness, owner: u64, now: u64) {
    while let Some(id) = h.tickets.owned_live(owner) {
        h.abandon(id, owner, now).unwrap();
    }
    h.tickets.forget(owner);
}

/// Run `schedule` at `now`. `Err` names the first scenario whose own issue
/// was refused, and why.
fn run(h: &mut Harness, schedule: &[Scenario], now: u64) -> Result<(), (&'static str, Refusal)> {
    for (n, scenario) in schedule.iter().enumerate() {
        let (asker, owner) = process(scenario.uid, n as u64);
        let id = h
            .issue_through(asker, owner, RESTART, SYSTEM, &[b"unit"], now, TTL, secret(n as u8 + 1))
            .map_err(|why| (scenario.name, why))?;
        match scenario.end {
            End::Answered => {
                h.present(id, now).unwrap();
                h.approve(id, now).unwrap();
            }
            End::Withdrawn => h.withdraw(id, now).unwrap(),
            End::Waiting => assert_eq!(h.state(id), Some(State::Issued)),
        }
        if scenario.closes {
            close(h, owner, now);
        }
    }
    Ok(())
}

/// `sc_limits`, call by call: the waiting limit, then the rate limit, each
/// refusing for its own reason and for no other.
fn limits_scenario(h: &mut Harness, now: u64) {
    let (asker, owner) = process(UID_LIMITS, 100);
    let issue = |h: &mut Harness, n: u8| h.issue_through(asker, owner, RESTART, SYSTEM, &[b"unit"], now, TTL, secret(100 + n));
    let one = issue(h, 1).expect("the limits scenario's first ticket");
    assert_eq!(issue(h, 2), Err(Refusal::AskerLimit));
    h.withdraw(one, now).unwrap();
    let three = issue(h, 3).expect("the waiting place was free");
    h.withdraw(three, now).unwrap();
    let four = issue(h, 4).expect("the waiting place was free");
    h.withdraw(four, now).unwrap();
    assert_eq!(RATE_ISSUES, 3);
    assert_eq!(issue(h, 5), Err(Refusal::RateLimit));
    close(h, owner, now);
}

#[test]
fn the_battery_fits_with_the_clock_standing_still() {
    let mut h = Harness::new();
    run(&mut h, &SCHEDULE, 0).unwrap();
    limits_scenario(&mut h, 0);
    // What is left: root's withdrawn ticket, kept for its minute.
    assert!(h.tickets.waiting().iter().all(Option::is_none));
}

#[test]
fn the_battery_fits_a_minute_after_another_battery_filled_every_account() {
    // `run-rt.sh` runs the rt battery first and sleeps 61 s: by then every
    // account is quiet, whoever held it and however full it was.
    let mut h = Harness::new();
    for uid in 0..RATE_USERS as u32 {
        // The battery's own users among them, with their three tickets.
        let uid = [UID_A, UID_B, UID_C, UID_D, UID_E, UID_LIMITS, ROOT].get(uid as usize).copied().unwrap_or(3000 + uid);
        for n in 0..RATE_ISSUES as u64 {
            let (asker, owner) = process(uid, 500 + u64::from(uid) * 8 + n);
            let id = h.issue_through(asker, owner, RESTART, SYSTEM, &[b"unit"], 0, TTL, secret(7)).unwrap();
            h.withdraw(id, 0).unwrap();
            close(&mut h, owner, 0);
        }
    }
    assert_eq!(run(&mut h, &SCHEDULE[..1], RATE_WINDOW_NS - 1).unwrap_err().1, Refusal::RateLimit);
    let later = 61 * SECOND;
    assert!(later >= RATE_WINDOW_NS);
    run(&mut h, &SCHEDULE, later).unwrap();
    limits_scenario(&mut h, later);
}

#[test]
fn the_schedule_uses_each_users_whole_rate_and_no_more() {
    let mut per_user = std::collections::BTreeMap::new();
    for scenario in &SCHEDULE {
        *per_user.entry(scenario.uid).or_insert(0usize) += 1;
    }
    assert!(per_user.values().all(|&issues| issues <= RATE_ISSUES), "{per_user:?}");
    // The limits scenario needs an account that nothing else has charged,
    // and the table must remember every user of the battery at once.
    assert!(!per_user.contains_key(&UID_LIMITS));
    assert!(per_user.len() < RATE_USERS);
    // At most one ticket outlives its scenario (root's, kept for a minute):
    // the table of eight never fills.
    assert!(SCHEDULE.iter().filter(|scenario| !scenario.closes).count() + RATE_ISSUES < MAX_TICKETS);
}

/// What the battery did before: nine scenarios, each a user of its own, then
/// the limits scenario. The ninth user to ask inside a minute finds no account
/// and is refused, which is what the limits scenario met as `EAGAIN` whenever
/// enough of the earlier requesters had got as far as asking.
#[test]
fn a_user_for_every_scenario_does_not_fit() {
    let old: Vec<Scenario> = [
        ("sc_single_use", 1500),
        ("sc_burn", 1501),
        ("sc_wrong_requester", ROOT),
        ("sc_answer_redeem_race", 1503),
        ("sc_withdraw_redeem_race", 1504),
        ("sc_expiry", 1505),
        ("sc_pidfd_games", 1506),
        ("sc_fork_identity", 1507),
        ("sc_foreign_presenter", 1508),
    ]
    .into_iter()
    .map(|(name, uid)| Scenario { name, uid, end: End::Withdrawn, closes: uid != ROOT })
    .collect();
    let mut h = Harness::new();
    // Nine scenarios, nine users, eight accounts.
    assert_eq!(run(&mut h, &old, 0), Err(("sc_foreign_presenter", Refusal::RateLimit)));
    // And the tenth, the limits scenario's own, is refused its first ticket.
    let (asker, owner) = process(UID_LIMITS, 100);
    assert_eq!(h.issue_through(asker, owner, RESTART, SYSTEM, &[b"unit"], 0, TTL, secret(9)), Err(Refusal::RateLimit));
}
