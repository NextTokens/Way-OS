// SPDX-License-Identifier: GPL-3.0-or-later

//! Every sequence of up to [`DEPTH`] calls on one ticket, from every call
//! that can be made to it, run beside the reference model.
//!
//! The ticket lives [`MIN_TTL_NS`] (5 s) and each `Wait` moves the clock 3 s,
//! so sequences cross the deadline with and without the timer having run.
//! After every call: the table agrees with the model; the record-then-change
//! rule holds (the harness checks it on every call); the ticket is granted at
//! most once and only after an approval; a token exists exactly while the
//! ticket is Approved; a final state never changes.
//!
//! Origin: WayOS2, branch `m8/consent-core`,
//! `crates/wk-consent/tests/exhaustive.rs`, changed with the core.

mod common;

use common::*;
use way_consent_host::audit::Event;
use way_consent_host::limits::MIN_TTL_NS;
use way_consent_host::table::{Refusal, Requester, State};
use way_consent_host::witness::Answer;

const DEPTH: usize = 5;

#[derive(Clone, Copy, Debug)]
enum Call {
    Show,
    /// Its presenter waits in line for the slot (nobody else is in it).
    LineUp,
    /// Its presenter asks for the card that is up to be taken down.
    Displace,
    Approve,
    Deny,
    Withdraw,
    /// Another process of the same user tries to take the ticket back.
    WithdrawByStranger,
    /// The file the ticket was issued through is closed.
    Abandon,
    Release,
    Timer,
    Wait,
    Redeem,
    RedeemWrongToken,
    RedeemWrongVerb,
    RedeemWrongHash,
}

const CALLS: [Call; 15] = [
    Call::Show,
    Call::LineUp,
    Call::Displace,
    Call::Approve,
    Call::Deny,
    Call::Withdraw,
    Call::WithdrawByStranger,
    Call::Abandon,
    Call::Release,
    Call::Timer,
    Call::Wait,
    Call::Redeem,
    Call::RedeemWrongToken,
    Call::RedeemWrongVerb,
    Call::RedeemWrongHash,
];

const STRANGER: Requester = Requester { ident: AGENT.ident + 1, ..AGENT };

fn run(sequence: &[Call]) {
    let mut h = Harness::new();
    let mut model = Model::default();
    let mut now = 0;
    let id = h.issue_through(AGENT, AGENT_FILE, RESTART, SYSTEM, &[b"nginx"], now, MIN_TTL_NS, secret(1)).unwrap();
    assert_eq!(model.issue(AGENT, AGENT_FILE, RESTART, SYSTEM, &[b"nginx"], now, MIN_TTL_NS, secret(1)), Ok(id.0));
    let right = restart_hash(b"nginx");
    let mut grants = 0;
    let mut final_state: Option<State> = None;
    for &call in sequence {
        let redeem = |h: &mut Harness, model: &mut Model, key, verb: &[u8], hash: [u8; 32], now| {
            let real = h.redeem(&token_for(id, secret(key)), verb, &hash, GATE, now);
            assert_eq!(real.as_ref().map(|_| ()).map_err(|e| *e), model.redeem(id.0, secret(key), verb, &hash, now));
            real.is_ok()
        };
        let granted = match call {
            Call::Show => {
                assert_eq!(h.show(id, now), model.show(id.0, now));
                false
            }
            Call::LineUp => {
                h.line_up(id, now);
                model.line_up(id.0, now);
                false
            }
            Call::Displace => {
                // Alone in the table there is never a card to take down:
                // the call can only expire the ticket or be refused.
                let real = h.displace(id, now);
                assert_eq!(real, model.displace(id.0, now));
                assert!(real.is_err());
                false
            }
            Call::Approve | Call::Deny => {
                let answer = if matches!(call, Call::Approve) { Answer::Approve } else { Answer::Deny };
                assert_eq!(h.answer(id, answer, now), model.answer(id.0, answer, now));
                false
            }
            Call::Withdraw => {
                assert_eq!(h.withdraw_as(id, AGENT, now), model.withdraw(id.0, AGENT, now));
                false
            }
            Call::WithdrawByStranger => {
                let real = h.withdraw_as(id, STRANGER, now);
                assert_eq!(real, model.withdraw(id.0, STRANGER, now));
                assert!(matches!(real, Err(Refusal::NotRequester | Refusal::UnknownTicket)));
                assert_eq!(h.poll(id, &STRANGER, now).err(), real.err());
                false
            }
            Call::Abandon => {
                assert_eq!(h.abandon(id, AGENT_FILE, now), model.abandon(id.0, AGENT_FILE, now));
                false
            }
            Call::Release => {
                assert_eq!(h.release(id), model.release(id.0));
                false
            }
            Call::Timer => {
                let real: Vec<u32> = h.expire(now).iter().map(|id| id.0).collect();
                assert_eq!(real, model.expire(now));
                false
            }
            Call::Wait => {
                now += 3 * SECOND;
                false
            }
            Call::Redeem => redeem(&mut h, &mut model, 1, RESTART, right, now),
            Call::RedeemWrongToken => redeem(&mut h, &mut model, 2, RESTART, right, now),
            Call::RedeemWrongVerb => redeem(&mut h, &mut model, 1, b"svc.stop", right, now),
            Call::RedeemWrongHash => redeem(&mut h, &mut model, 1, RESTART, restart_hash(b"sshd"), now),
        };
        if granted {
            grants += 1;
            assert_eq!(grants, 1, "{sequence:?}");
            let approved = h.log.iter().any(|r| r.ticket == id && matches!(r.event, Event::Approved { .. }));
            assert!(approved, "{sequence:?}");
        }
        model.compare(&h);
        let state = h.state(id);
        assert_eq!(h.token(id).is_some(), state == Some(State::Approved), "{sequence:?}");
        // What the requester is told agrees, and it gets a token only while
        // the approval can still be used.
        match h.poll(id, &AGENT, now) {
            Ok(outcome) => {
                assert_eq!(Some(outcome.state), state);
                let usable = state == Some(State::Approved) && now < outcome.expires_ns;
                assert_eq!(outcome.token.is_some(), usable, "{sequence:?}");
            }
            Err(refusal) => assert_eq!((refusal, state), (Refusal::UnknownTicket, None)),
        }
        if let Some(was) = final_state {
            assert!(state == Some(was) || state.is_none(), "{sequence:?}: {was:?} became {state:?}");
        }
        if let Some(state) = state.filter(|s| s.is_final()) {
            final_state = Some(state);
        }
        if state.is_none() {
            // Released: nothing names the ticket any more.
            assert!(h.tickets.info(id).is_none() && h.tickets.owned_live(AGENT_FILE).is_none());
        }
    }
}

#[test]
fn every_short_sequence_on_one_ticket() {
    let mut sequence = Vec::with_capacity(DEPTH);
    let mut count = 0u64;
    fn walk(sequence: &mut Vec<Call>, count: &mut u64) {
        run(sequence);
        *count += 1;
        if sequence.len() == DEPTH {
            return;
        }
        for call in CALLS {
            sequence.push(call);
            walk(sequence, count);
            sequence.pop();
        }
    }
    walk(&mut sequence, &mut count);
    let expected: u64 = (0..=DEPTH as u32).map(|k| (CALLS.len() as u64).pow(k)).sum();
    assert_eq!(count, expected);
}
