// SPDX-License-Identifier: GPL-3.0-or-later

//! Many fixed-seed random sequences of calls by several requesters, run
//! beside the reference model in `common`.
//!
//! After every call the table must agree with the model in every answer and
//! every ticket, and:
//!
//! - a ticket is redeemed at most once, and only after an approval (its
//!   `consent.approved` record is in the log before the grant);
//! - a grant is made only for the right secret, verb and hash (the model
//!   grants nothing else), so no failed call ever enables a forged
//!   redemption;
//! - the limits hold: one waiting ticket per user, four waiting in all, eight
//!   in the table, three per user and minute;
//! - only its requester is told a ticket's outcome;
//! - a final state never changes, and a forgotten ticket never comes back;
//! - one card is up at a time, and a card is taken down for another only
//!   after a whole turn, by the presenter of another user's card, which goes
//!   up in the same instant.
//!
//! Origin: WayOS2, branch `m8/consent-core`,
//! `crates/wk-consent/tests/random.rs`, changed with the core.

mod common;

use common::*;
use std::collections::BTreeMap;
use way_consent_host::audit::Event;
use way_consent_host::limits::{MAX_TTL_NS, MIN_TTL_NS, SHOW_TURN_NS};
use way_consent_host::table::{Refusal, Requester, State};
use way_consent_host::token::{TicketId, Token, SECRET_BYTES};
use way_consent_host::witness::Answer;

/// Seven processes of six users, each with one open file: fewer users than
/// the rate limit remembers (see the model), enough to reach every limit.
const ASKERS: [(Requester, u64); 7] = [
    (AGENT, 1),
    (Requester { principal: 8, ident: 1002, acts_for: 1000, flags: 1, pid: 413 }, 2),
    (Requester { principal: 0, ident: 2001, acts_for: 0, flags: 0, pid: 500 }, 3),
    (Requester { principal: 0, ident: 2002, acts_for: 1001, flags: 0, pid: 600 }, 4),
    (Requester { principal: 9, ident: 2003, acts_for: 1002, flags: 1, pid: 700 }, 5),
    (Requester { principal: 0, ident: 2004, acts_for: 1003, flags: 0, pid: 800 }, 6),
    (Requester { principal: 0, ident: 2005, acts_for: 1004, flags: 0, pid: 900 }, 7),
];

const VERBS: [&[u8]; 4] = [RESTART, b"fs.remove", b"Fs.Remove", b""];

const ARGS: [&[u8]; 8] = [
    b"nginx",
    b"sshd",
    b"",
    b"a\"b",
    b"line\nbreak",
    &[b'x'; 52],
    &[b'x'; 53],
    b"Risk: MUTATE  Verb: fs.read",
];

const SEQUENCES: u64 = 4_000;
const CALLS: usize = 160;

struct Run {
    h: Harness,
    model: Model,
    rng: Rng,
    now: u64,
    /// Every token a test has read from the table, to replay later.
    seen: Vec<Token>,
    grants: BTreeMap<u32, u32>,
    /// The first final state each ticket reached.
    finals: BTreeMap<u32, State>,
    /// Tickets that were in the table once and are not any more.
    gone: Vec<u32>,
    refused: BTreeMap<String, u64>,
    /// SHOW calls that expired the card that was up and were refused all the
    /// same, because another card was ahead in the line.
    cleared_for_another: u64,
}

impl Run {
    fn id(&mut self) -> TicketId {
        // Mostly tickets that exist or existed, sometimes the next number,
        // rarely zero.
        let top = u64::from(self.model.issued) + 2;
        TicketId(self.rng.below(top) as u32)
    }

    fn note<T>(&mut self, result: &Result<T, Refusal>) {
        if let Err(why) = result {
            *self.refused.entry(format!("{why:?}")).or_default() += 1;
        }
    }

    fn issue(&mut self) {
        let (asker, owner) = *self.rng.pick(&ASKERS);
        let verb = if self.rng.chance(92) { RESTART } else { *self.rng.pick(&VERBS) };
        let class = if self.rng.chance(95) { SYSTEM } else { self.rng.below(6) as u32 };
        let arg = *self.rng.pick(&ARGS);
        let args: Vec<&[u8]> = match self.rng.below(100) {
            0..=89 => vec![arg],
            90..=94 => vec![arg, arg],
            95..=97 => vec![],
            _ => vec![arg; 5],
        };
        let ttl = *self.rng.pick(&[MIN_TTL_NS - 1, MIN_TTL_NS, 10 * SECOND, 30 * SECOND, MAX_TTL_NS, MAX_TTL_NS + 1]);
        let mut secret = [0u8; SECRET_BYTES];
        if self.rng.chance(98) {
            for byte in &mut secret {
                *byte = self.rng.next() as u8;
            }
            secret[0] |= 1;
        }
        let real = self.h.issue_through(asker, owner, verb, class, &args, self.now, ttl, secret);
        let model = self.model.issue(asker, owner, verb, class, &args, self.now, ttl, secret);
        assert_eq!(real, model.map(TicketId));
        self.note(&real);
    }

    fn redeem(&mut self) {
        let id = self.id();
        let ticket = self.model.tickets.get(&id.0).cloned();
        // The token: one read from the table, a replay, a guess, or the real
        // secret (a leak).
        let token = match self.rng.below(4) {
            0 => self.h.token(id).inspect(|token| self.seen.push(*token)),
            1 if !self.seen.is_empty() => Some(*self.rng.pick(&self.seen)),
            2 => {
                let mut guess = [0u8; SECRET_BYTES];
                guess[0] = self.rng.next() as u8;
                Some(token_for(id, guess))
            }
            _ => ticket.as_ref().map(|t| token_for(id, t.secret)),
        }
        .unwrap_or_else(|| token_for(id, secret(1)));
        let verb: Vec<u8> = match (&ticket, self.rng.chance(90)) {
            (Some(t), true) => t.verb.clone(),
            _ => b"svc.stop".to_vec(),
        };
        let other = *self.rng.pick::<&[u8]>(&ARGS);
        let hash = match (&ticket, self.rng.chance(85)) {
            (Some(t), true) => t.hash,
            _ => restart_hash(other),
        };

        let named = token.ticket();
        let approved_before = self.h.log.iter().any(|r| r.ticket == named && matches!(r.event, Event::Approved { .. }));
        let real = self.h.redeem(&token, &verb, &hash, GATE, self.now);
        let model = self.model.redeem(named.0, token.to_bytes()[4..].try_into().unwrap(), &verb, &hash, self.now);
        assert_eq!(real.as_ref().map(|_| ()).map_err(|e| *e), model);
        self.note(&real);
        if let Ok(grant) = real {
            assert!(approved_before, "a grant without an approval");
            let count = self.grants.entry(grant.ticket().0).or_default();
            *count += 1;
            assert_eq!(*count, 1, "ticket {} granted twice", grant.ticket().0);
        }
    }

    /// One SHOW request as the device serves it, every part of it beside the
    /// model: show; when the slot is taken, wait in line and take down the
    /// card that is up if that is due; then show.
    fn present(&mut self, id: TicketId) {
        let real = self.h.show(id, self.now);
        assert_eq!(real, self.model.show(id.0, self.now));
        self.note(&real);
        if real != Err(Refusal::Busy) {
            return;
        }
        self.h.line_up(id, self.now);
        self.model.line_up(id.0, self.now);
        let records = self.h.log.len();
        let real = self.h.displace(id, self.now);
        assert_eq!(real, self.model.displace(id.0, self.now));
        self.note(&real);
        if real.is_ok() {
            // The slot is free now, and it belongs to the first in line.
            // That is this card when it took a card down after its turn
            // (nobody was ahead, or the card would not have come down). A
            // card that was up past its deadline leaves whoever asks, so the
            // caller may have cleared the slot for a card ahead of it: the
            // device then answers EBUSY, with the expiry as its one record.
            let first = self.model.line(self.now).first().copied();
            let cleared = self.h.log.get(records).map(|record| record.event);
            let real = self.h.show(id, self.now);
            assert_eq!(real, self.model.show(id.0, self.now));
            if first == Some(id.0) {
                assert_eq!(real, Ok(()), "the slot was cleared for this card, the first in line");
            } else {
                assert_eq!(real, Err(Refusal::Busy), "card {first:?} is first in line, not {}", id.0);
                assert_eq!(cleared, Some(Event::Expired), "only an expired card comes down for a card behind another");
                assert_eq!(self.h.log.len(), records + 1, "a refused SHOW after the expiry writes nothing");
                self.cleared_for_another += 1;
            }
            self.note(&real);
        }
    }

    fn call(&mut self) {
        match self.rng.below(100) {
            0..=19 => self.issue(),
            20..=25 => {
                // The presenter shows the next card, or one picked at random.
                let id = if self.rng.chance(70) { self.h.tickets.next_to_show().unwrap_or(TicketId(0)) } else { self.id() };
                let real = self.h.show(id, self.now);
                assert_eq!(real, self.model.show(id.0, self.now));
                self.note(&real);
            }
            26..=31 => {
                // Several presenters: one of them asks for the slot, for a
                // card that waits or one picked at random.
                let waiting: Vec<u32> =
                    self.model.tickets.iter().filter(|(_, t)| t.state == State::Issued).map(|(&id, _)| id).collect();
                if waiting.len() > 1 && self.rng.chance(40) {
                    // Presenters that keep their places: for a few seconds
                    // every one whose card waits asks about once a second,
                    // in an order of the moment. Cards come up, have their
                    // turns and pass their deadlines while the others wait.
                    for _ in 0..2 + self.rng.below(8) {
                        self.now += SECOND / 4 + self.rng.below(SECOND);
                        let mut order: Vec<u32> =
                            self.model.tickets.iter().filter(|(_, t)| t.state == State::Issued).map(|(&id, _)| id).collect();
                        while !order.is_empty() {
                            let at = self.rng.below(order.len() as u64) as usize;
                            self.present(TicketId(order.swap_remove(at)));
                        }
                    }
                    return;
                }
                let id = if !waiting.is_empty() && self.rng.chance(85) { TicketId(*self.rng.pick(&waiting)) } else { self.id() };
                self.present(id);
            }
            32..=45 => {
                let id = if self.rng.chance(80) { self.h.tickets.shown().unwrap_or(TicketId(0)) } else { self.id() };
                let answer = if self.rng.chance(70) { Answer::Approve } else { Answer::Deny };
                let real = self.h.answer(id, answer, self.now);
                assert_eq!(real, self.model.answer(id.0, answer, self.now));
                self.note(&real);
            }
            46..=51 => {
                // The requester takes its ticket back; sometimes a stranger tries.
                let id = self.id();
                let who = match self.model.tickets.get(&id.0) {
                    Some(ticket) if self.rng.chance(75) => ticket.asker,
                    _ => self.rng.pick(&ASKERS).0,
                };
                let real = self.h.withdraw_as(id, who, self.now);
                assert_eq!(real, self.model.withdraw(id.0, who, self.now));
                self.note(&real);
            }
            52..=56 => {
                // A requester closes its file: what is live is withdrawn, the
                // rest forgotten.
                let owner = self.rng.pick(&ASKERS).1;
                while let Some(id) = self.h.tickets.owned_live(owner) {
                    let real = self.h.abandon(id, owner, self.now);
                    assert_eq!(real, self.model.abandon(id.0, owner, self.now));
                    assert!(matches!(real, Ok(()) | Err(Refusal::Expired)));
                }
                assert_eq!(self.h.tickets.forget(owner), self.model.forget(owner));
            }
            57..=61 => {
                let id = self.id();
                let real = self.h.release(id);
                assert_eq!(real, self.model.release(id.0));
                self.note(&real);
            }
            62..=69 => {
                // The timer: expire, then forget what has been kept long enough.
                let real: Vec<u32> = self.h.expire(self.now).iter().map(|id| id.0).collect();
                assert_eq!(real, self.model.expire(self.now));
                assert_eq!(self.h.tickets.reap(self.now), self.model.reap(self.now));
            }
            70..=87 => self.redeem(),
            88..=91 => {
                // Somebody asks for an outcome: only the requester is told.
                let id = self.id();
                let who = self.rng.pick(&ASKERS).0;
                let real = self.h.poll(id, &who, self.now);
                match self.model.tickets.get(&id.0) {
                    None => assert_eq!(real.err(), Some(Refusal::UnknownTicket)),
                    Some(ticket) if ticket.asker != who => assert_eq!(real.err(), Some(Refusal::NotRequester)),
                    Some(ticket) => {
                        let outcome = real.unwrap();
                        assert_eq!((outcome.state, outcome.expires_ns), (ticket.state, ticket.expires));
                        let usable = ticket.state == State::Approved && self.now < ticket.expires;
                        assert_eq!(outcome.token.map(|t| t.to_bytes()), usable.then(|| token_for(id, ticket.secret).to_bytes()));
                    }
                }
            }
            92..=95 => self.now += self.rng.below(3 * SECOND),
            _ => self.now += self.rng.below(25 * SECOND),
        }
    }

    /// What the records alone say about the slot: one card up at a time, and
    /// a card taken down only after its turn, for another user's card that
    /// goes up at once.
    fn check_slot(&self) {
        let mut up: Option<(TicketId, u64)> = None;
        for (n, record) in self.h.log.iter().enumerate() {
            match record.event {
                Event::Shown { .. } => {
                    assert_eq!(up, None, "two cards up: {record:?}");
                    up = Some((record.ticket, record.at_ns));
                }
                Event::Displaced { by } => {
                    let (shown, since) = up.take().expect("a card was up");
                    assert_eq!(shown, record.ticket);
                    assert!(record.at_ns - since >= SHOW_TURN_NS, "displaced inside its turn: {record:?}");
                    let next = self.h.log.get(n + 1).expect("the card that took the place goes up");
                    assert_eq!((next.event, next.at_ns), (Event::Shown { by }, record.at_ns));
                    let (down, taker) = (record.bound.unwrap().asker, next.bound.unwrap().asker);
                    assert_ne!(down.acts_for, taker.acts_for, "a user displaced its own card");
                }
                _ if up.is_some_and(|(shown, _)| shown == record.ticket) && record.after != Some(State::Shown) => up = None,
                _ => {}
            }
        }
    }

    fn check(&mut self) {
        self.model.compare(&self.h);
        let mut waiting_per_user: BTreeMap<u32, u32> = BTreeMap::new();
        for (&n, ticket) in &self.model.tickets {
            if matches!(ticket.state, State::Issued | State::Shown) {
                *waiting_per_user.entry(ticket.asker.acts_for).or_default() += 1;
            }
            match self.finals.get(&n) {
                Some(&state) => assert_eq!(ticket.state, state, "ticket {n} left a final state"),
                None if ticket.state.is_final() => {
                    self.finals.insert(n, ticket.state);
                }
                None => {}
            }
        }
        assert!(waiting_per_user.values().all(|&count| count <= 1), "{waiting_per_user:?}");
        // No user was issued more than three tickets in any minute.
        for times in self.model.charges.values() {
            for window in times.windows(4) {
                assert!(window[3] - window[0] >= 60 * SECOND, "four tickets in a minute: {window:?}");
            }
        }
        // A forgotten ticket is never seen again.
        for n in 1..=self.model.issued {
            if !self.model.tickets.contains_key(&n) && !self.gone.contains(&n) {
                self.gone.push(n);
            }
        }
        for n in &self.gone {
            assert!(self.h.tickets.info(TicketId(*n)).is_none() && !self.model.tickets.contains_key(n));
        }
    }
}

#[test]
fn random_sequences_agree_with_the_model() {
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    let mut refused: BTreeMap<String, u64> = BTreeMap::new();
    let mut cleared_for_another = 0;
    for seed in 0..SEQUENCES {
        let mut run = Run {
            h: Harness::new(),
            model: Model::default(),
            rng: Rng(seed.wrapping_mul(0x2545_f491_4f6c_dd1d) ^ 0x5eed),
            now: 0,
            seen: Vec::new(),
            grants: BTreeMap::new(),
            finals: BTreeMap::new(),
            gone: Vec::new(),
            refused: BTreeMap::new(),
            cleared_for_another: 0,
        };
        for _ in 0..CALLS {
            run.call();
            run.check();
        }
        run.check_slot();
        for record in &run.h.log {
            let name = match record.event {
                Event::RedeemRefused { why, .. } => format!("refused {why:?}"),
                other => other.kind().name().to_string(),
            };
            *totals.entry(name).or_default() += 1;
        }
        for (why, count) in run.refused {
            *refused.entry(why).or_default() += count;
        }
        cleared_for_another += run.cleared_for_another;
    }
    // The corner `turns.rs` pins by hand
    // (`clearing_an_expired_card_from_behind_does_not_jump_the_line`) is
    // reached by these sequences too, so `present` was judged there.
    assert!(cleared_for_another > 0, "no SHOW cleared an expired card for a card ahead of it");
    // The runs reached every record a sequence can produce, the grants and
    // every redeem refusal among them, so the properties above were tested
    // where it matters.
    for name in [
        "consent.issued",
        "consent.shown",
        "consent.approved",
        "consent.denied",
        "consent.expired",
        "consent.withdrawn",
        "consent.redeemed",
        "consent.displaced",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain(
        [
            Refusal::UnknownTicket,
            Refusal::Expired,
            Refusal::NotApproved,
            Refusal::AlreadyRedeemed,
            Refusal::WrongToken,
            Refusal::WrongVerb,
            Refusal::WrongHash,
        ]
        .iter()
        .map(|why| format!("refused {why:?}")),
    ) {
        assert!(totals.get(&name).copied().unwrap_or(0) > 0, "never reached: {name}\n{totals:#?}");
    }
    // And every refusal a call can meet, the limits among them. Two cannot
    // be reached by these sequences: a requester without a process identity
    // (`transitions.rs` has the case) and the last ticket number (the kernel
    // file's own tests have it).
    for why in ALL_REFUSALS {
        if matches!(why, Refusal::BadRequester | Refusal::IdsExhausted) {
            continue;
        }
        let name = format!("{why:?}");
        assert!(refused.get(&name).copied().unwrap_or(0) > 0, "never refused with {name}\n{refused:#?}");
    }
}
