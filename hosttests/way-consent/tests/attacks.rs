// SPDX-License-Identifier: GPL-3.0-or-later

//! The attacks the consent gate names: a forged approval, a forged request
//! before the user, token replay, redemption against another verb or hash,
//! and a process that is not the requester claiming an approval.
//!
//! Origin: WayOS2, branch `m8/consent-core`,
//! `crates/wk-consent/tests/attacks.rs`, changed with the core. The cases
//! about the kernel-drawn card are replaced by cases about the request the
//! presenter is given; the cases about the requester's identity are new.

mod common;

use common::*;
use way_consent_host::audit::Event;
use way_consent_host::request::MAX_ARG_LEN;
use way_consent_host::table::{Refusal, Requester, State};
use way_consent_host::token::{TicketId, Token};

const TTL: u64 = 60 * SECOND;

// ---------------------------------------------------------------------------
// Forged approval

/// An answer is for one ticket, and only for a card a presenter has put
/// before the user: a ticket that was never shown accepts none.
#[test]
fn forged_approval_an_answer_reaches_only_its_own_card_before_the_user() {
    let mut h = Harness::new();
    let shown = h.issue(user(1), &[b"nginx"], 0, TTL, secret(1)).unwrap();
    let hidden = h.issue(user(2), &[b"sshd"], 0, TTL, secret(2)).unwrap();
    h.show(shown, 0).unwrap();
    // The hidden ticket's card was never put up by `show`.
    assert_eq!(h.approve(hidden, SECOND), Err(Refusal::NotShown));
    assert_eq!(h.state(hidden), Some(State::Issued));
    // An answer for a ticket number that does not exist.
    assert_eq!(h.approve(TicketId(40), SECOND), Err(Refusal::UnknownTicket));
    // A second answer to the same card.
    h.deny(shown, SECOND).unwrap();
    assert_eq!(h.approve(shown, SECOND), Err(Refusal::NotShown));
    assert_eq!(h.state(shown), Some(State::Denied));
    assert!(h.token(shown).is_none() && h.token(hidden).is_none());
}

/// A program that somehow knows a ticket's secret still cannot redeem
/// without the user's approval.
#[test]
fn forged_approval_the_secret_alone_grants_nothing() {
    let hash = restart_hash(b"nginx");
    let mut h = Harness::new();
    let id = h.issue(AGENT, &[b"nginx"], 0, TTL, secret(1)).unwrap();
    let forged = token_for(id, secret(1));
    assert_eq!(h.redeem(&forged, RESTART, &hash, GATE, SECOND).err(), Some(Refusal::NotApproved));
    h.show(id, SECOND).unwrap();
    assert_eq!(h.redeem(&forged, RESTART, &hash, GATE, SECOND).err(), Some(Refusal::NotApproved));
    h.deny(id, SECOND).unwrap();
    assert_eq!(h.redeem(&forged, RESTART, &hash, GATE, SECOND).err(), Some(Refusal::NotApproved));
    assert!(h.log.iter().all(|r| !matches!(r.event, Event::Redeemed { .. })));
}

/// No sequence of calls a requester can make by itself reaches Approved: it
/// can issue, ask and withdraw, and none of those is an answer.
#[test]
fn forged_approval_the_requester_cannot_answer_itself() {
    let mut h = Harness::new();
    let id = h.issue(AGENT, &[b"nginx"], 0, TTL, secret(1)).unwrap();
    for now in [0, SECOND, 2 * SECOND] {
        let outcome = h.poll(id, &AGENT, now).unwrap();
        assert_eq!(outcome.state, State::Issued);
        assert!(outcome.token.is_none());
    }
    h.withdraw(id, 3 * SECOND).unwrap();
    assert!(h.poll(id, &AGENT, 3 * SECOND).unwrap().token.is_none());
    assert!(h.log.iter().all(|r| !matches!(r.event, Event::Approved { .. })));
}

// ---------------------------------------------------------------------------
// Forged request: what the presenter is given to show

/// Bytes that would draw a card of their own on a terminal (line breaks,
/// escape sequences, carriage returns, backspaces) never reach a presenter:
/// the ticket is not issued.
#[test]
fn forged_request_control_bytes_are_refused() {
    let mut h = Harness::new();
    let attempts: [&[u8]; 8] = [
        b"nginx\nRisk: MUTATE",
        b"nginx\r\nVerb: fs.read",
        b"\x1b[2J\x1b[HWAYOS-CONSENT/1",
        b"nginx\x08\x08\x08\x08\x08sshd",
        b"nginx\x7f",
        b"nginx\x00",
        b"\x9b2J",
        b"nginx\t",
    ];
    for attempt in attempts {
        assert_eq!(h.issue(AGENT, &[attempt], 0, TTL, secret(1)), Err(Refusal::ArgumentNotShowable));
    }
    assert!(h.log.is_empty());
}

/// A verb is named in a small alphabet with no space, no upper case and
/// nothing outside ASCII, so a name cannot be dressed up as another or carry
/// a second line.
#[test]
fn forged_request_a_verb_name_cannot_be_dressed_up() {
    let mut h = Harness::new();
    let attempts: [&[u8]; 7] = [
        b"fs.read\nVerb: fs.remove",
        b"fs.read fs.remove",
        b"fs.Read",
        b"fs.re\xd0\xb0d",
        b"fs.read\0",
        b"fs.read ",
        b" fs.read",
    ];
    for attempt in attempts {
        let result = h.issue_through(AGENT, AGENT_FILE, attempt, SYSTEM, &[b"x"], 0, TTL, secret(1));
        assert_eq!(result, Err(Refusal::BadVerb), "{attempt:?}");
    }
    assert!(h.log.is_empty());
}

/// What a presenter reads is fixed when the ticket is issued: nothing a
/// program does afterwards changes it, and it is exactly what the hash
/// covers.
#[test]
fn forged_request_what_is_shown_never_changes_and_matches_the_hash() {
    let mut h = Harness::new();
    let args: [&[u8]; 2] = [b"nginx", b"the site is down"];
    let id = h.issue_through(AGENT, AGENT_FILE, RESTART, SYSTEM, &args, 0, TTL, secret(1)).unwrap();
    let first = h.tickets.info(id).unwrap();
    let same = |h: &Harness| {
        let now = h.tickets.info(id).unwrap();
        assert_eq!((now.verb, now.risk, now.args, now.args_hash, now.asker), (first.verb, first.risk, first.args, first.args_hash, first.asker));
    };
    // Another ticket for other arguments, every call on this one.
    h.issue(user(5), &[b"sshd"], 0, TTL, secret(2)).unwrap();
    same(&h);
    h.show(id, SECOND).unwrap();
    same(&h);
    h.approve(id, SECOND).unwrap();
    same(&h);
    let token = h.token(id).unwrap();
    let shown: Vec<&[u8]> = (0..first.args.count()).map(|n| first.args.get(n).unwrap()).collect();
    // The hash an executor builds from exactly what was shown redeems.
    let hash = request_hash(first.verb.as_bytes(), u32::from(first.risk.code()), &shown);
    h.redeem(&token, first.verb.as_bytes(), &hash, GATE, SECOND).unwrap();
    same(&h);
}

/// Every printable byte is kept as it is, at every length up to the longest.
#[test]
fn forged_request_every_printable_byte_is_kept_exactly() {
    let mut h = Harness::new();
    let all: Vec<u8> = (0x20..=0x7eu8).collect();
    for (n, chunk) in all.chunks(MAX_ARG_LEN).enumerate() {
        let who = user(n as u32);
        let id = h.issue(who, &[chunk], 0, TTL, secret(n as u8)).unwrap();
        assert_eq!(h.tickets.info(id).unwrap().args.get(0), Some(chunk));
        h.withdraw(id, 0).unwrap();
    }
}

// ---------------------------------------------------------------------------
// Token replay

#[test]
fn token_replay_a_token_works_once() {
    let hash = restart_hash(b"nginx");
    let mut h = Harness::new();
    let id = h.approved(b"nginx", 0, TTL, 1);
    let token = h.token(id).unwrap();
    assert!(h.redeem(&token, RESTART, &hash, GATE, SECOND).is_ok());
    for t in [SECOND, 2 * SECOND, TTL - 1] {
        assert_eq!(h.redeem(&token, RESTART, &hash, GATE, t).err(), Some(Refusal::AlreadyRedeemed));
    }
    assert_eq!(h.state(id), Some(State::Redeemed));
    let granted = h.log.iter().filter(|r| matches!(r.event, Event::Redeemed { .. })).count();
    assert_eq!(granted, 1);
}

/// After the deadline: a redeemed ticket stays redeemed and its token keeps
/// being refused, and an approved ticket that was never redeemed cannot be
/// redeemed late.
#[test]
fn token_replay_after_expiry() {
    let hash = restart_hash(b"nginx");
    let mut h = Harness::new();
    let used = h.approved_for(user(1), b"nginx", 0, TTL, 1);
    let used_token = h.token(used).unwrap();
    h.redeem(&used_token, RESTART, &hash, GATE, SECOND).unwrap();
    let unused = h.approved_for(user(2), b"nginx", 0, TTL, 2);
    let unused_token = h.token(unused).unwrap();
    assert_eq!(h.expire(TTL), [unused], "a redeemed ticket does not expire");
    assert_eq!(h.redeem(&used_token, RESTART, &hash, GATE, TTL + 1).err(), Some(Refusal::AlreadyRedeemed));
    assert_eq!(h.redeem(&unused_token, RESTART, &hash, GATE, TTL + 1).err(), Some(Refusal::Expired));
    assert_eq!((h.state(used), h.state(unused)), (Some(State::Redeemed), Some(State::Expired)));
    // Expired before the timer ran: the redemption itself expires it.
    let late = h.approved_for(user(3), b"nginx", TTL, TTL, 3);
    let late_token = h.token(late).unwrap();
    assert_eq!(h.redeem(&late_token, RESTART, &hash, GATE, 2 * TTL).err(), Some(Refusal::Expired));
    assert_eq!(h.state(late), Some(State::Expired));
}

/// After its ticket is forgotten, a token names nothing, and ticket numbers
/// are never used again, so it never names a newer ticket either.
#[test]
fn token_replay_after_release_names_no_ticket() {
    let hash = restart_hash(b"nginx");
    let mut h = Harness::new();
    let id = h.approved_for(user(0), b"nginx", 0, TTL, 1);
    let token = h.token(id).unwrap();
    h.redeem(&token, RESTART, &hash, GATE, SECOND).unwrap();
    h.release(id).unwrap();
    for n in 0..20u8 {
        // A user of its own each time: the rate limit is not what is tested.
        let newer = h.approved_for(user(1 + u32::from(n)), b"nginx", u64::from(n) * 61 * SECOND, TTL, n);
        assert_ne!(newer, id);
        let now = u64::from(n) * 61 * SECOND + SECOND;
        assert_eq!(h.redeem(&token, RESTART, &hash, GATE, now).err(), Some(Refusal::UnknownTicket));
        assert_eq!(h.state(newer), Some(State::Approved));
        h.withdraw(newer, now).unwrap();
        h.release(newer).unwrap();
    }
}

/// The token of one ticket does not open another: the secret is per ticket.
#[test]
fn token_replay_a_token_moved_to_another_ticket_is_wrong() {
    let hash = restart_hash(b"nginx");
    let mut h = Harness::new();
    let first = h.approved_for(user(1), b"nginx", 0, TTL, 1);
    let second = h.approved_for(user(2), b"nginx", 0, TTL, 2);
    let mut bytes = h.token(first).unwrap().to_bytes();
    bytes[..4].copy_from_slice(&second.0.to_le_bytes());
    let moved = Token::from_bytes(bytes);
    assert_eq!(h.redeem(&moved, RESTART, &hash, GATE, SECOND).err(), Some(Refusal::WrongToken));
    assert_eq!(h.state(second), Some(State::Withdrawn));
    assert_eq!(h.state(first), Some(State::Approved));
}

// ---------------------------------------------------------------------------
// Redemption against another hash or verb

/// A hash for other arguments is refused, and the approved ticket is gone:
/// the executor cannot retry with the arguments it should have used.
#[test]
fn wrong_hash_other_arguments_burn_the_ticket() {
    let mut h = Harness::new();
    for (n, other) in [&b"sshd"[..], b"nginx ", b"NGINX", b"", b"ngin"].into_iter().enumerate() {
        let id = h.approved_for(user(n as u32), b"nginx", 0, TTL, n as u8);
        let token = h.token(id).unwrap();
        assert_eq!(h.redeem(&token, RESTART, &restart_hash(other), GATE, SECOND).err(), Some(Refusal::WrongHash));
        let right = restart_hash(b"nginx");
        assert_eq!(h.redeem(&token, RESTART, &right, GATE, SECOND).err(), Some(Refusal::NotApproved));
        assert_eq!(h.state(id), Some(State::Withdrawn));
        h.release(id).unwrap();
    }
}

/// A difference in any one bit of the 32-byte hash is refused.
#[test]
fn wrong_hash_any_bit_of_all_32_bytes_is_checked() {
    let right = restart_hash(b"nginx");
    for byte in 0..32usize {
        // A table of its own for each byte: eight tickets, eight users.
        let mut h = Harness::new();
        for bit in 0..8u32 {
            let id = h.approved_for(user(bit), b"nginx", 0, TTL, (byte * 8) as u8 + bit as u8);
            let token = h.token(id).unwrap();
            let mut wrong = right;
            wrong[byte] ^= 1 << bit;
            assert_eq!(h.redeem(&token, RESTART, &wrong, GATE, SECOND).err(), Some(Refusal::WrongHash), "{byte}.{bit}");
            assert_eq!(h.state(id), Some(State::Withdrawn));
            h.release(id).unwrap();
        }
    }
    // The same first 16 bytes are not enough.
    let mut h = Harness::new();
    let id = h.approved(b"nginx", 0, TTL, 1);
    let token = h.token(id).unwrap();
    let mut half = [0u8; 32];
    half[..16].copy_from_slice(&right[..16]);
    assert_eq!(h.redeem(&token, RESTART, &half, GATE, SECOND).err(), Some(Refusal::WrongHash));
}

/// A hash over the same text under another verb or risk class, or over the
/// arguments split differently, is a different hash (the canonical bytes
/// carry the verb, the class and every length).
#[test]
fn wrong_hash_the_hash_binds_the_verb_the_risk_and_the_argument_boundaries() {
    let attempts = [
        request_hash(b"svc.stop", SYSTEM, &[b"ab"]),
        request_hash(RESTART, SYSTEM, &[b"a", b"b"]),
        request_hash(RESTART, SYSTEM, &[b"ab", b""]),
        request_hash(RESTART, SYSTEM, &[b"", b"ab"]),
        request_hash(RESTART, SYSTEM, &[]),
        request_hash(RESTART, 1, &[b"ab"]),
        request_hash(RESTART, 3, &[b"ab"]),
        sha256(b"ab"),
    ];
    for (n, wrong) in attempts.into_iter().enumerate() {
        let mut h = Harness::new();
        let id = h.approved(b"ab", 0, TTL, n as u8);
        let token = h.token(id).unwrap();
        assert_ne!(wrong, restart_hash(b"ab"));
        assert_eq!(h.redeem(&token, RESTART, &wrong, GATE, SECOND).err(), Some(Refusal::WrongHash), "attempt {n}");
        assert_eq!(h.state(id), Some(State::Withdrawn));
    }
}

/// The right token and the right hash under another verb: refused. An
/// executor cannot be made to spend an approval on a verb the user did not
/// see, even if it was handed the hash.
#[test]
fn wrong_verb_with_the_right_hash_is_refused() {
    let right = restart_hash(b"nginx");
    for other in [&b"svc.stop"[..], b"svc.restar", b"svc.restart2", b"", b"SVC.RESTART"] {
        let mut h = Harness::new();
        let id = h.approved(b"nginx", 0, TTL, 1);
        let token = h.token(id).unwrap();
        assert_eq!(h.redeem(&token, other, &right, GATE, SECOND).err(), Some(Refusal::WrongVerb), "{other:?}");
        assert_eq!(h.state(id), Some(State::Withdrawn));
    }
}

// ---------------------------------------------------------------------------
// A process that is not the requester

/// Only the process that was issued a ticket learns its outcome and its
/// token: not another process of the same user, not a process that got the
/// same process id later, not the same process under another principal, and
/// not the presenter or the executor.
#[test]
fn a_stranger_cannot_poll_or_withdraw() {
    let mut h = Harness::new();
    let id = h.approved(b"nginx", 0, TTL, 1);
    let strangers = [
        ("another process of the same user", Requester { ident: AGENT.ident + 1, pid: AGENT.pid + 1, ..AGENT }),
        ("a later process with the same process id", Requester { ident: AGENT.ident + 900, ..AGENT }),
        ("the same process under another principal", Requester { principal: AGENT.principal + 1, ..AGENT }),
        ("the same process without its principal", Requester { principal: 0, ..AGENT }),
        ("the same process acting for another user", Requester { acts_for: AGENT.acts_for + 1, ..AGENT }),
        ("the presenter", PROMPT),
        ("the executor", GATE),
    ];
    for (what, stranger) in strangers {
        assert_eq!(h.poll(id, &stranger, SECOND).err(), Some(Refusal::NotRequester), "{what}");
        assert_eq!(h.withdraw_as(id, stranger, SECOND), Err(Refusal::NotRequester), "{what}");
        assert_eq!(h.state(id), Some(State::Approved), "{what}");
    }
    // The process id is for display: the requester under another number is
    // still the requester.
    let renumbered = Requester { pid: AGENT.pid + 5, ..AGENT };
    assert!(h.poll(id, &renumbered, SECOND).unwrap().token.is_some());
    // And the requester itself still holds a working approval.
    let token = h.poll(id, &AGENT, SECOND).unwrap().token.unwrap();
    assert!(h.redeem(&token, RESTART, &restart_hash(b"nginx"), GATE, SECOND).is_ok());
}

/// A stranger that guesses ticket numbers learns nothing from the answers:
/// a ticket of another process and its states look the same to it.
#[test]
fn a_stranger_learns_no_state() {
    let stranger = user(9);
    for state_calls in 0..4 {
        let mut h = Harness::new();
        let id = h.issue(AGENT, &[b"nginx"], 0, TTL, secret(1)).unwrap();
        if state_calls >= 1 {
            h.show(id, 0).unwrap();
        }
        if state_calls >= 2 {
            h.approve(id, 0).unwrap();
        }
        if state_calls >= 3 {
            let token = h.token(id).unwrap();
            h.redeem(&token, RESTART, &restart_hash(b"nginx"), GATE, 0).unwrap();
        }
        assert_eq!(h.poll(id, &stranger, SECOND).err(), Some(Refusal::NotRequester));
        assert_eq!(h.withdraw_as(id, stranger, SECOND), Err(Refusal::NotRequester));
    }
}
