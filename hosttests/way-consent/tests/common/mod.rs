// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared by the integration tests: the parties, a second writing of the
//! canonical bytes, a random generator, a harness that checks the
//! record-then-change rule on every call, and a small reference model of the
//! machine.
//!
//! Origin: WayOS2, branch `m8/consent-core`,
//! `crates/wk-consent/tests/common/mod.rs`, changed with the core.
#![allow(dead_code)]

use std::collections::BTreeMap;
use way_consent_host::audit::{Event, Kind, Record, PACKED_BYTES};
use way_consent_host::limits::{
    KEEP_NS, LINE_KEEP_NS, MAX_TICKETS, MAX_TTL_NS, MAX_WAITING, MIN_TTL_NS, RATE_ISSUES, RATE_WINDOW_NS, SHOW_TURN_NS,
};
use way_consent_host::request::{Risk, MAX_ARGS, MAX_ARG_LEN, MAX_VERB_LEN};
use way_consent_host::table::{
    Grant, Outcome, Redemption, Refusal, Request, Requester, State, Step, TicketInfo, Tickets,
};
use way_consent_host::token::{TicketId, Token, SECRET_BYTES};
use way_consent_host::witness::{Answer, PresenterWitness};

pub use way_consent_host::sha256::sha256;

pub const SECOND: u64 = 1_000_000_000;

/// The verb of most tests, and its risk class.
pub const RESTART: &[u8] = b"svc.restart";
pub const SYSTEM: u32 = 2;

/// An agent, as the kernel sees it: a minted principal acting for user 1000.
pub const AGENT: Requester = Requester { principal: 7, ident: 1001, acts_for: 1000, flags: 1, pid: 412 };
/// The open file the agent issues through.
pub const AGENT_FILE: u64 = 1;
/// The program that shows cards: no principal of its own, root.
pub const PROMPT: Requester = Requester { principal: 0, ident: 55, acts_for: 0, flags: 0, pid: 30 };
/// The executor: the gate that carries out approved actions.
pub const GATE: Requester = Requester { principal: 0, ident: 77, acts_for: 0, flags: 0, pid: 20 };

/// A process of its own for user `uid`, with no principal.
pub fn user(uid: u32) -> Requester {
    Requester { principal: 0, ident: 5000 + u64::from(uid), acts_for: uid, flags: 0, pid: 100 + uid as i32 }
}

/// The canonical bytes of a request, written here a second time and
/// differently (docs/interfaces/way-consent.md, "The hash").
pub fn canonical(verb: &[u8], risk: u32, args: &[&[u8]]) -> Vec<u8> {
    let mut out = (verb.len() as u16).to_le_bytes().to_vec();
    out.extend_from_slice(verb);
    out.push(risk as u8);
    out.extend_from_slice(&(args.len() as u16).to_le_bytes());
    for arg in args {
        out.extend_from_slice(&(arg.len() as u16).to_le_bytes());
        out.extend_from_slice(arg);
    }
    out
}

/// The hash an executor computes from its own request.
pub fn request_hash(verb: &[u8], risk: u32, args: &[&[u8]]) -> [u8; 32] {
    sha256(&canonical(verb, risk, args))
}

/// The hash for a restart of `unit`.
pub fn restart_hash(unit: &[u8]) -> [u8; 32] {
    request_hash(RESTART, SYSTEM, &[unit])
}

/// The token a program would hold if it knew a ticket's secret.
pub fn token_for(id: TicketId, secret: [u8; SECRET_BYTES]) -> Token {
    let mut bytes = [0u8; 16];
    bytes[..4].copy_from_slice(&id.0.to_le_bytes());
    bytes[4..].copy_from_slice(&secret);
    Token::from_bytes(bytes)
}

/// A different secret for every ticket of a test, never zero.
pub fn secret(n: u8) -> [u8; SECRET_BYTES] {
    [n.wrapping_mul(17) | 1, n, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
}

/// SplitMix64: small, fixed, and good enough to drive tests.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `bound`.
    pub fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }

    /// True `percent` times in a hundred.
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

pub const ALL_STATES: [State; 7] = [
    State::Issued,
    State::Shown,
    State::Approved,
    State::Denied,
    State::Expired,
    State::Withdrawn,
    State::Redeemed,
];

pub const ALL_REFUSALS: [Refusal; 26] = [
    Refusal::BadVerb,
    Refusal::BadRisk,
    Refusal::WrongArgumentCount,
    Refusal::ArgumentTooLong,
    Refusal::ArgumentNotShowable,
    Refusal::BadRequester,
    Refusal::BadExpiry,
    Refusal::WeakSecret,
    Refusal::AskerLimit,
    Refusal::WaitingLimit,
    Refusal::TableFull,
    Refusal::RateLimit,
    Refusal::IdsExhausted,
    Refusal::UnknownTicket,
    Refusal::NotRequester,
    Refusal::NotIssued,
    Refusal::Busy,
    Refusal::NotShown,
    Refusal::AlreadyFinal,
    Refusal::StillLive,
    Refusal::Expired,
    Refusal::NotApproved,
    Refusal::AlreadyRedeemed,
    Refusal::WrongToken,
    Refusal::WrongVerb,
    Refusal::WrongHash,
];

/// The payload of an audit entry read back, as a reader of the chain would,
/// using only the layout the kernel file documents.
#[derive(PartialEq, Eq, Debug)]
pub struct Unpacked {
    pub ticket: TicketId,
    pub after: Option<State>,
    pub why: Option<Refusal>,
    pub risk: u8,
    pub verb: Vec<u8>,
    pub hash: [u8; 32],
    /// Principal, process identity, user and flags of the requester.
    pub asker: (u64, u64, u32, u32),
    pub actor_ident: u64,
}

pub fn unpack(p: &[u8; PACKED_BYTES]) -> Unpacked {
    let u32_at = |at: usize| u32::from_le_bytes(p[at..at + 4].try_into().unwrap());
    let u64_at = |at: usize| u64::from_le_bytes(p[at..at + 8].try_into().unwrap());
    let state = |code: u8| (code != 0).then(|| *ALL_STATES.iter().find(|s| s.code() == code).expect("a state code"));
    let why = |code: u8| (code != 0).then(|| *ALL_REFUSALS.iter().find(|r| r.code() == code).expect("a refusal code"));
    let verb_len = p[7] as usize;
    assert!(verb_len <= MAX_VERB_LEN);
    assert!(p[8 + verb_len..40].iter().all(|&b| b == 0), "the verb field is not zero padded");
    Unpacked {
        ticket: TicketId(u32_at(0)),
        after: state(p[4]),
        why: why(p[5]),
        risk: p[6],
        verb: p[8..8 + verb_len].to_vec(),
        hash: p[40..72].try_into().unwrap(),
        asker: (u64_at(72), u64_at(80), u32_at(88), u32_at(92)),
        actor_ident: u64_at(96),
    }
}

/// What the payload keeps of a record, taken from the record itself.
pub fn expected(record: &Record) -> Unpacked {
    let (actor, why) = match record.event {
        Event::Shown { by }
        | Event::Displaced { by }
        | Event::Approved { by }
        | Event::Denied { by }
        | Event::Redeemed { by } => (Some(by), None),
        Event::RedeemRefused { by, why } => (Some(by), Some(why)),
        Event::Issued | Event::Withdrawn => (record.bound.map(|b| b.asker), None),
        Event::Expired => (None, None),
    };
    Unpacked {
        ticket: record.ticket,
        after: record.after,
        why,
        risk: record.bound.map_or(0, |b| b.risk.code()),
        verb: record.bound.map_or(Vec::new(), |b| b.verb.as_bytes().to_vec()),
        hash: record.bound.map_or([0; 32], |b| b.args_hash),
        asker: record.bound.map_or((0, 0, 0, 0), |b| (b.asker.principal, b.asker.ident, b.asker.acts_for, b.asker.flags)),
        actor_ident: actor.map_or(0, |a| a.ident),
    }
}

/// The record's audit payload holds, without loss, everything it promises.
pub fn check_packed(record: &Record) {
    assert_eq!(unpack(&record.packed()), expected(record), "{record:?}");
}

/// What a test can see of the whole table: every ticket's fields and token,
/// the card that is up and the next deadline.
pub type Snapshot = Vec<(Option<TicketInfo>, Option<[u8; 16]>, Option<TicketId>, Option<u64>)>;

/// A table, with every call checked for the record-then-change rule:
///
/// - each call is first made and dropped without `commit`, and must have
///   changed nothing;
/// - made again, it must decide the same record;
/// - after `commit`, the ticket must be in the state the record announced.
pub struct Harness {
    pub tickets: Tickets,
    /// The highest ticket number handed out so far.
    pub issued: u32,
    /// Every record, in order.
    pub log: Vec<Record>,
}

impl Default for Harness {
    fn default() -> Harness {
        Harness::new()
    }
}

impl Harness {
    pub fn new() -> Harness {
        Harness { tickets: Tickets::new(sha256), issued: 0, log: Vec::new() }
    }

    /// The token of a ticket, read the only way there is: by its requester.
    pub fn token(&self, id: TicketId) -> Option<Token> {
        let asker = self.tickets.info(id)?.asker;
        self.tickets.poll(id, &asker, 0).ok()?.token
    }

    pub fn poll(&self, id: TicketId, who: &Requester, now: u64) -> Result<Outcome, Refusal> {
        self.tickets.poll(id, who, now)
    }

    pub fn snapshot(&self) -> Snapshot {
        (1..=self.issued + 1)
            .map(|n| {
                let id = TicketId(n);
                (
                    self.tickets.info(id),
                    self.token(id).map(|token| token.to_bytes()),
                    self.tickets.shown(),
                    self.tickets.next_deadline(),
                )
            })
            .collect()
    }

    pub fn state(&self, id: TicketId) -> Option<State> {
        self.tickets.info(id).map(|info| info.state)
    }

    fn check_record(&self, record: &Record, before: &Snapshot) {
        // What the record says the ticket binds is what the ticket binds.
        let info = self.tickets.info(record.ticket);
        assert_eq!(info.map(|info| info.state), record.after, "{record:?}: the state is not the one announced");
        match (record.bound, info) {
            (Some(bound), Some(info)) => {
                assert_eq!(
                    (bound.asker, bound.verb, bound.risk, bound.args_hash),
                    (info.asker, info.verb, info.risk, info.args_hash)
                );
            }
            (None, None) => {}
            (bound, info) => panic!("{record:?}: bound {bound:?} but ticket {info:?}"),
        }
        // No call touches any ticket but the one its record names.
        let now = self.snapshot();
        for (n, (old, new)) in before.iter().zip(&now).enumerate() {
            if n as u32 + 1 != record.ticket.0 {
                assert_eq!((&old.0, &old.1), (&new.0, &new.1), "{record:?} changed ticket {}", n + 1);
            }
        }
    }

    /// Run one call that gives a [`Step`].
    pub fn step<T: PartialEq + std::fmt::Debug>(
        &mut self,
        call: impl for<'a> Fn(&'a mut Tickets) -> Result<Step<'a, T>, Refusal>,
    ) -> Result<T, Refusal> {
        let before = self.snapshot();
        // Decided, recorded, not committed: nothing may have changed.
        let dry = call(&mut self.tickets).map(|step| *step.record());
        assert_eq!(self.snapshot(), before, "a step that was not committed changed the table");
        match call(&mut self.tickets) {
            Err(refusal) => {
                assert_eq!(dry, Err(refusal));
                assert_eq!(self.snapshot(), before, "a refused call changed the table");
                Err(refusal)
            }
            Ok(step) => {
                let record = *step.record();
                assert_eq!(dry, Ok(record));
                check_packed(&record);
                self.log.push(record);
                let outcome = step.commit();
                self.issued = self.issued.max(record.ticket.0);
                self.check_record(&record, &before);
                outcome
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue_through(
        &mut self,
        asker: Requester,
        owner: u64,
        verb: &[u8],
        risk: u32,
        args: &[&[u8]],
        now: u64,
        ttl: u64,
        secret: [u8; SECRET_BYTES],
    ) -> Result<TicketId, Refusal> {
        let request = Request { verb, risk, args };
        let result = self.step(|tickets| tickets.issue(asker, owner, &request, now, ttl, secret));
        if let Ok(id) = result {
            let record = self.log.last().unwrap();
            assert_eq!((record.event, record.ticket, record.at_ns), (Event::Issued, id, now));
        }
        result
    }

    /// Issue a restart of the unit named by the one argument, through a file
    /// of the asker's own (numbered by its process identity).
    pub fn issue(
        &mut self,
        asker: Requester,
        args: &[&[u8]],
        now: u64,
        ttl: u64,
        secret: [u8; SECRET_BYTES],
    ) -> Result<TicketId, Refusal> {
        self.issue_through(asker, asker.ident, RESTART, SYSTEM, args, now, ttl, secret)
    }

    pub fn show(&mut self, id: TicketId, now: u64) -> Result<(), Refusal> {
        self.step(|tickets| tickets.show(id, PROMPT, now))
    }

    /// The presenter of `id` was refused the slot and waits in line. That is
    /// no change of any ticket and writes no record.
    pub fn line_up(&mut self, id: TicketId, now: u64) {
        let (before, records) = (self.snapshot(), self.log.len());
        self.tickets.line_up(id, now);
        assert_eq!(self.snapshot(), before, "waiting in line changed a ticket");
        assert_eq!(self.log.len(), records);
    }

    /// Take down the card that is up, for the card of `id`.
    pub fn displace(&mut self, id: TicketId, now: u64) -> Result<(), Refusal> {
        self.step(|tickets| tickets.displace(id, PROMPT, now))
    }

    /// One SHOW request, as the device serves it: show; when the slot is
    /// taken, wait in line and take down the card that is up if its turn is
    /// over and nobody is ahead; then show.
    pub fn present(&mut self, id: TicketId, now: u64) -> Result<(), Refusal> {
        match self.show(id, now) {
            Err(Refusal::Busy) => {
                self.line_up(id, now);
                self.displace(id, now)?;
                self.show(id, now)
            }
            other => other,
        }
    }

    pub fn answer(&mut self, id: TicketId, answer: Answer, now: u64) -> Result<(), Refusal> {
        self.step(|tickets| tickets.answer(PresenterWitness::holding_the_right(id, PROMPT), answer, now))
    }

    pub fn approve(&mut self, id: TicketId, now: u64) -> Result<(), Refusal> {
        self.answer(id, Answer::Approve, now)
    }

    pub fn deny(&mut self, id: TicketId, now: u64) -> Result<(), Refusal> {
        self.answer(id, Answer::Deny, now)
    }

    /// Withdraw, as the given process.
    pub fn withdraw_as(&mut self, id: TicketId, who: Requester, now: u64) -> Result<(), Refusal> {
        self.step(|tickets| tickets.withdraw(id, &who, now))
    }

    /// Withdraw, as the ticket's own requester.
    pub fn withdraw(&mut self, id: TicketId, now: u64) -> Result<(), Refusal> {
        match self.tickets.info(id) {
            Some(info) => self.withdraw_as(id, info.asker, now),
            None => self.withdraw_as(id, AGENT, now),
        }
    }

    pub fn abandon(&mut self, id: TicketId, owner: u64, now: u64) -> Result<(), Refusal> {
        self.step(|tickets| tickets.abandon(id, owner, now))
    }

    pub fn release(&mut self, id: TicketId) -> Result<(), Refusal> {
        let before = self.snapshot();
        let result = self.tickets.release(id);
        let after = self.snapshot();
        for (n, (old, new)) in before.iter().zip(&after).enumerate() {
            if result.is_ok() && n as u32 + 1 == id.0 {
                assert!(new.0.is_none() && new.1.is_none());
            } else {
                assert_eq!((&old.0, &old.1), (&new.0, &new.1));
            }
        }
        result
    }

    /// The timer: expire everything that is due. Returns the tickets that
    /// expired, in order.
    pub fn expire(&mut self, now: u64) -> Vec<TicketId> {
        let mut expired = Vec::new();
        loop {
            let before = self.snapshot();
            let dry = self.tickets.expire(now).map(|step| *step.record());
            assert_eq!(self.snapshot(), before);
            let Some(step) = self.tickets.expire(now) else {
                assert_eq!(dry, None);
                return expired;
            };
            let record = *step.record();
            assert_eq!(dry, Some(record));
            assert_eq!((record.event, record.after, record.at_ns), (Event::Expired, Some(State::Expired), now));
            assert_eq!(record.actor(), None);
            check_packed(&record);
            self.log.push(record);
            assert_eq!(step.commit(), Ok(()));
            self.check_record(&record, &before);
            expired.push(record.ticket);
        }
    }

    pub fn redeem(
        &mut self,
        token: &Token,
        verb: &[u8],
        hash: &[u8; 32],
        by: Requester,
        now: u64,
    ) -> Result<Grant, Refusal> {
        let before = self.snapshot();
        let dry = *self.tickets.redeem(token, verb, hash, by, now).record();
        assert_eq!(self.snapshot(), before, "a redemption that was not committed changed the table");
        let attempt: Redemption<'_> = self.tickets.redeem(token, verb, hash, by, now);
        let record = *attempt.record();
        assert_eq!(dry, record);
        assert_eq!((record.ticket, record.at_ns), (token.ticket(), now));
        check_packed(&record);
        let changes = attempt.changes_the_ticket();
        self.log.push(record);
        let outcome = attempt.commit();
        self.check_record(&record, &before);
        // An attempt that said it changes nothing changed nothing.
        if !changes {
            assert_eq!(self.snapshot(), before);
        }
        // The record and the outcome say the same thing.
        match (&outcome, record.event) {
            (Ok(grant), Event::Redeemed { by: redeemer }) => {
                assert_eq!(redeemer, by);
                assert_eq!(record.after, Some(State::Redeemed));
                let bound = record.bound.unwrap();
                assert_eq!(
                    (grant.ticket(), grant.asker(), grant.verb(), grant.risk()),
                    (record.ticket, bound.asker, bound.verb, bound.risk)
                );
            }
            (Err(refusal), Event::RedeemRefused { by: redeemer, why }) => {
                assert_eq!((redeemer, why), (by, *refusal));
            }
            (outcome, event) => panic!("outcome {outcome:?} with record {event:?}"),
        }
        // Whatever was presented, the ticket it named cannot be redeemed by a
        // later attempt.
        assert_ne!(self.state(token.ticket()), Some(State::Approved));
        assert!(self.token(token.ticket()).is_none());
        outcome
    }

    /// The whole way to an approved ticket for a restart of `unit`, asked for
    /// by `asker`.
    pub fn approved_for(&mut self, asker: Requester, unit: &[u8], now: u64, ttl: u64, n: u8) -> TicketId {
        let id = self.issue(asker, &[unit], now, ttl, secret(n)).unwrap();
        self.show(id, now).unwrap();
        self.approve(id, now).unwrap();
        id
    }

    /// The same, by the agent.
    pub fn approved(&mut self, unit: &[u8], now: u64, ttl: u64, n: u8) -> TicketId {
        self.approved_for(AGENT, unit, now, ttl, n)
    }
}

/// One ticket, as the reference model sees it.
#[derive(Clone, Debug)]
pub struct ModelTicket {
    pub asker: Requester,
    pub owner: u64,
    pub state: State,
    pub expires: u64,
    /// When it became final.
    pub settled: u64,
    /// When its card last went up.
    pub shown_at: u64,
    /// Its place in the line for the slot: the how-manieth refused presenter
    /// its own was, and when that one last asked.
    pub line: Option<(u64, u64)>,
    pub secret: [u8; SECRET_BYTES],
    pub verb: Vec<u8>,
    pub risk: u32,
    pub hash: [u8; 32],
}

/// The machine again, as small as it can be written: a map and one `match`
/// per call. The tests run it beside the real table and compare every answer
/// and every state.
///
/// Its rate limit is the rule as a sentence says it (no more than three
/// tickets for one user in any minute), which is what the table's ring of
/// marks must amount to while no more users are active than the table has
/// places for. The tests that use the model keep to that many users.
#[derive(Default)]
pub struct Model {
    pub tickets: BTreeMap<u32, ModelTicket>,
    pub issued: u32,
    /// Every time each user was issued a ticket.
    pub charges: BTreeMap<u32, Vec<u64>>,
    /// How many presenters have joined the line for the slot so far.
    pub joined: u64,
}

fn is_final(state: State) -> bool {
    matches!(state, State::Denied | State::Expired | State::Withdrawn | State::Redeemed)
}

fn is_waiting(state: State) -> bool {
    matches!(state, State::Issued | State::Shown)
}

impl Model {
    fn overdue(&self, id: u32, now: u64) -> bool {
        self.tickets.get(&id).is_some_and(|ticket| !is_final(ticket.state) && now >= ticket.expires)
    }

    fn settle(ticket: &mut ModelTicket, state: State, now: u64) {
        ticket.state = state;
        ticket.settled = now;
    }

    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        &mut self,
        asker: Requester,
        owner: u64,
        verb: &[u8],
        risk: u32,
        args: &[&[u8]],
        now: u64,
        ttl: u64,
        secret: [u8; SECRET_BYTES],
    ) -> Result<u32, Refusal> {
        let verb_ok = !verb.is_empty()
            && verb.len() <= 32
            && verb.iter().all(|b| b"abcdefghijklmnopqrstuvwxyz0123456789._".contains(b));
        if !verb_ok {
            return Err(Refusal::BadVerb);
        }
        if !(1..=3).contains(&risk) {
            return Err(Refusal::BadRisk);
        }
        if args.len() > 4 {
            return Err(Refusal::WrongArgumentCount);
        }
        for arg in args {
            if arg.len() > 52 {
                return Err(Refusal::ArgumentTooLong);
            }
            if arg.iter().any(|&b| !(0x20..=0x7e).contains(&b)) {
                return Err(Refusal::ArgumentNotShowable);
            }
        }
        if asker.ident == 0 {
            return Err(Refusal::BadRequester);
        }
        if !(5 * SECOND..=120 * SECOND).contains(&ttl) || now.checked_add(ttl).is_none() {
            return Err(Refusal::BadExpiry);
        }
        if secret == [0; SECRET_BYTES] {
            return Err(Refusal::WeakSecret);
        }
        let waiting: Vec<&ModelTicket> = self.tickets.values().filter(|t| is_waiting(t.state)).collect();
        if waiting.iter().any(|t| t.asker.acts_for == asker.acts_for) {
            return Err(Refusal::AskerLimit);
        }
        if waiting.len() >= 4 {
            return Err(Refusal::WaitingLimit);
        }
        if self.tickets.len() >= 8 {
            return Err(Refusal::TableFull);
        }
        let recent = self
            .charges
            .get(&asker.acts_for)
            .map_or(0, |times| times.iter().filter(|&&at| now - at < 60 * SECOND).count());
        if recent >= 3 {
            return Err(Refusal::RateLimit);
        }
        self.issued += 1;
        self.charges.entry(asker.acts_for).or_default().push(now);
        let hash = sha256(&canonical(verb, risk, args));
        let ticket = ModelTicket {
            asker,
            owner,
            state: State::Issued,
            expires: now + ttl,
            settled: 0,
            shown_at: 0,
            line: None,
            secret,
            verb: verb.to_vec(),
            risk,
            hash,
        };
        self.tickets.insert(self.issued, ticket);
        Ok(self.issued)
    }

    /// The line for the slot as a sentence says it: the Issued tickets,
    /// before their deadlines, whose presenters asked for the slot within the
    /// last two seconds, in the order those presenters joined.
    pub fn line(&self, now: u64) -> Vec<u32> {
        let mut line: Vec<(u64, u32)> = self
            .tickets
            .iter()
            .filter(|(_, t)| t.state == State::Issued && now < t.expires)
            .filter_map(|(&id, t)| t.line.filter(|&(_, asked)| now.saturating_sub(asked) < 2 * SECOND).map(|(nth, _)| (nth, id)))
            .collect();
        line.sort();
        line.into_iter().map(|(_, id)| id).collect()
    }

    /// Somebody else is entitled to the slot before `id`.
    fn behind(&self, id: u32, now: u64) -> bool {
        self.line(now).first().is_some_and(|&first| first != id)
    }

    pub fn show(&mut self, id: u32, now: u64) -> Result<(), Refusal> {
        let busy = self.tickets.values().any(|ticket| ticket.state == State::Shown) || self.behind(id, now);
        let overdue = self.overdue(id, now);
        let ticket = self.tickets.get_mut(&id).ok_or(Refusal::UnknownTicket)?;
        if overdue {
            Self::settle(ticket, State::Expired, now);
            return Err(Refusal::Expired);
        }
        match ticket.state {
            State::Issued if busy => Err(Refusal::Busy),
            State::Issued => {
                ticket.state = State::Shown;
                ticket.shown_at = now;
                ticket.line = None;
                Ok(())
            }
            _ => Err(Refusal::NotIssued),
        }
    }

    pub fn line_up(&mut self, id: u32, now: u64) {
        let waiting = self.line(now).contains(&id);
        let overdue = self.overdue(id, now);
        if let Some(ticket) = self.tickets.get_mut(&id).filter(|t| t.state == State::Issued && !overdue) {
            let nth = match ticket.line.filter(|_| waiting) {
                Some((nth, _)) => nth,
                None => {
                    self.joined += 1;
                    self.joined
                }
            };
            ticket.line = Some((nth, now));
        }
    }

    pub fn displace(&mut self, id: u32, now: u64) -> Result<(), Refusal> {
        let overdue = self.overdue(id, now);
        let behind = self.behind(id, now);
        let up = self.tickets.iter().find(|(_, t)| t.state == State::Shown).map(|(&n, _)| n);
        let ticket = self.tickets.get_mut(&id).ok_or(Refusal::UnknownTicket)?;
        if overdue {
            Self::settle(ticket, State::Expired, now);
            return Err(Refusal::Expired);
        }
        if ticket.state != State::Issued {
            return Err(Refusal::NotIssued);
        }
        let up_overdue = up.is_some_and(|up| self.overdue(up, now));
        let up = up.and_then(|up| self.tickets.get_mut(&up)).ok_or(Refusal::Busy)?;
        if up_overdue {
            Self::settle(up, State::Expired, now);
            return Ok(());
        }
        if now < up.shown_at + 15 * SECOND || behind {
            return Err(Refusal::Busy);
        }
        up.state = State::Issued;
        Ok(())
    }

    pub fn answer(&mut self, id: u32, answer: Answer, now: u64) -> Result<(), Refusal> {
        let overdue = self.overdue(id, now);
        let ticket = self.tickets.get_mut(&id).ok_or(Refusal::UnknownTicket)?;
        if overdue {
            Self::settle(ticket, State::Expired, now);
            return Err(Refusal::Expired);
        }
        match (ticket.state, answer) {
            (State::Shown, Answer::Approve) => {
                ticket.state = State::Approved;
                Ok(())
            }
            (State::Shown, Answer::Deny) => {
                Self::settle(ticket, State::Denied, now);
                Ok(())
            }
            _ => Err(Refusal::NotShown),
        }
    }

    fn retract(&mut self, id: u32, mine: impl Fn(&ModelTicket) -> bool, now: u64) -> Result<(), Refusal> {
        let overdue = self.overdue(id, now);
        let ticket = self.tickets.get_mut(&id).ok_or(Refusal::UnknownTicket)?;
        if !mine(ticket) {
            return Err(Refusal::NotRequester);
        }
        if overdue {
            Self::settle(ticket, State::Expired, now);
            return Err(Refusal::Expired);
        }
        if is_final(ticket.state) {
            return Err(Refusal::AlreadyFinal);
        }
        Self::settle(ticket, State::Withdrawn, now);
        Ok(())
    }

    pub fn withdraw(&mut self, id: u32, who: Requester, now: u64) -> Result<(), Refusal> {
        let same = |t: &ModelTicket| {
            (t.asker.principal, t.asker.ident, t.asker.acts_for) == (who.principal, who.ident, who.acts_for)
        };
        self.retract(id, same, now)
    }

    pub fn abandon(&mut self, id: u32, owner: u64, now: u64) -> Result<(), Refusal> {
        self.retract(id, |t| t.owner == owner, now)
    }

    pub fn release(&mut self, id: u32) -> Result<(), Refusal> {
        let ticket = self.tickets.get(&id).ok_or(Refusal::UnknownTicket)?;
        if !is_final(ticket.state) {
            return Err(Refusal::StillLive);
        }
        self.tickets.remove(&id);
        Ok(())
    }

    /// Returns how many tickets were forgotten.
    pub fn forget(&mut self, owner: u64) -> usize {
        let before = self.tickets.len();
        self.tickets.retain(|_, t| !(is_final(t.state) && t.owner == owner));
        before - self.tickets.len()
    }

    /// Returns how many tickets were forgotten.
    pub fn reap(&mut self, now: u64) -> usize {
        let before = self.tickets.len();
        self.tickets.retain(|_, t| !(is_final(t.state) && now >= t.settled && now - t.settled >= 60 * SECOND));
        before - self.tickets.len()
    }

    pub fn expire(&mut self, now: u64) -> Vec<u32> {
        let due: Vec<u32> = self.tickets.keys().copied().filter(|&id| self.overdue(id, now)).collect();
        for id in &due {
            Self::settle(self.tickets.get_mut(id).unwrap(), State::Expired, now);
        }
        due
    }

    pub fn redeem(
        &mut self,
        id: u32,
        secret: [u8; SECRET_BYTES],
        verb: &[u8],
        hash: &[u8; 32],
        now: u64,
    ) -> Result<(), Refusal> {
        let overdue = self.overdue(id, now);
        let ticket = self.tickets.get_mut(&id).ok_or(Refusal::UnknownTicket)?;
        if overdue {
            Self::settle(ticket, State::Expired, now);
            return Err(Refusal::Expired);
        }
        match ticket.state {
            State::Approved => {
                let verdict = if secret != ticket.secret {
                    Err(Refusal::WrongToken)
                } else if verb != ticket.verb {
                    Err(Refusal::WrongVerb)
                } else if *hash != ticket.hash {
                    Err(Refusal::WrongHash)
                } else {
                    Ok(())
                };
                Self::settle(ticket, if verdict.is_ok() { State::Redeemed } else { State::Withdrawn }, now);
                verdict
            }
            State::Expired => Err(Refusal::Expired),
            State::Redeemed => Err(Refusal::AlreadyRedeemed),
            _ => Err(Refusal::NotApproved),
        }
    }

    /// The real table must look exactly like the model.
    pub fn compare(&self, real: &Harness) {
        assert_eq!(self.issued, real.issued);
        for n in 1..=self.issued + 1 {
            let id = TicketId(n);
            let info = real.tickets.info(id);
            let token = real.token(id).map(|token| token.to_bytes());
            match self.tickets.get(&n) {
                None => assert!(info.is_none() && token.is_none(), "ticket {n}"),
                Some(ticket) => {
                    let info = info.unwrap_or_else(|| panic!("ticket {n} is missing"));
                    assert_eq!(info.state, ticket.state, "ticket {n}");
                    assert_eq!(
                        (info.asker, info.verb.as_bytes(), u32::from(info.risk.code()), info.args_hash, info.expires_ns),
                        (ticket.asker, &ticket.verb[..], ticket.risk, ticket.hash, ticket.expires)
                    );
                    // A token exists exactly while the ticket is Approved.
                    let expected = (ticket.state == State::Approved).then(|| token_for(id, ticket.secret).to_bytes());
                    assert_eq!(token, expected, "ticket {n}");
                }
            }
        }
        let shown: Vec<u32> = self.tickets.iter().filter(|(_, t)| t.state == State::Shown).map(|(&id, _)| id).collect();
        assert!(shown.len() <= 1, "two cards before the user: {shown:?}");
        assert_eq!(real.tickets.shown().map(|id| id.0), shown.first().copied());
        let next = if shown.is_empty() {
            self.tickets.iter().find(|(_, t)| t.state == State::Issued).map(|(&id, _)| id)
        } else {
            None
        };
        assert_eq!(real.tickets.next_to_show().map(|id| id.0), next);
        let deadline = self.tickets.values().filter(|t| !is_final(t.state)).map(|t| t.expires).min();
        assert_eq!(real.tickets.next_deadline(), deadline);
        // The presenter's list: the waiting tickets, the oldest first.
        let waiting: Vec<(u32, State)> =
            self.tickets.iter().filter(|(_, t)| is_waiting(t.state)).map(|(&id, t)| (id, t.state)).collect();
        let listed: Vec<(u32, State)> = real.tickets.waiting().iter().flatten().map(|&(id, state)| (id.0, state)).collect();
        assert_eq!(listed, waiting);
        // The limits hold at every moment.
        assert!(self.tickets.len() <= MAX_TICKETS);
        assert!(waiting.len() <= MAX_WAITING);
    }
}

// The model's numbers are the kernel's.
const _: () = assert!(MAX_TICKETS == 8 && MAX_WAITING == 4 && RATE_ISSUES == 3 && MAX_ARGS == 4 && MAX_ARG_LEN == 52);
const _: () = assert!(MIN_TTL_NS == 5 * SECOND && MAX_TTL_NS == 120 * SECOND);
const _: () = assert!(KEEP_NS == 60 * SECOND && RATE_WINDOW_NS == 60 * SECOND && MAX_VERB_LEN == 32);
const _: () = assert!(SHOW_TURN_NS == 15 * SECOND && LINE_KEEP_NS == 2 * SECOND);

/// Used by the tests that name a risk class as a value.
pub fn risk(code: u32) -> Risk {
    Risk::from_code(code).expect("a risk class")
}

/// Used by the tests that look at the kinds of the records written.
pub fn kinds(log: &[Record]) -> Vec<&'static str> {
    log.iter().map(|record| record.kind().name()).collect()
}

/// Every kind there is.
pub const ALL_KINDS: [Kind; 9] = [
    Kind::Issued,
    Kind::Shown,
    Kind::Approved,
    Kind::Denied,
    Kind::Expired,
    Kind::Withdrawn,
    Kind::Redeemed,
    Kind::RedeemRefused,
    Kind::Displaced,
];
