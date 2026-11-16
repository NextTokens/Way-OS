// SPDX-License-Identifier: GPL-3.0-or-later

//! Every transition and every refusal, one case each.
//!
//! Origin: WayOS2, branch `m8/consent-core`,
//! `crates/wk-consent/tests/transitions.rs`, changed with the core.

mod common;

use common::*;
use way_consent_host::audit::{Bound, Event, Kind, Record, PACKED_BYTES};
use way_consent_host::limits::{MAX_TTL_NS, MIN_TTL_NS};
use way_consent_host::request::{Verb, MAX_ARG_LEN, MAX_VERB_LEN};
use way_consent_host::table::{Refusal, Requester, State};
use way_consent_host::token::{TicketId, Token, SECRET_BYTES};

const TTL: u64 = 60 * SECOND;

/// One call on a ticket, for the cases that try each call in turn.
type CallOn<'a> = &'a dyn Fn(&mut Harness, TicketId) -> Result<(), Refusal>;

/// A request: verb, risk class and arguments.
type Proposal<'a> = (&'a [u8], u32, &'a [&'a [u8]]);

/// What a redemption attempt presents: token, verb and hash.
type Attempt<'a> = &'a dyn Fn(TicketId) -> (Token, &'static [u8], [u8; 32]);

fn token(h: &Harness, id: TicketId) -> Token {
    h.token(id).expect("an approved ticket has a token")
}

/// The tests' SHA-256 is SHA-256 (FIPS 180-4 examples), so the hashes below
/// are the real ones.
#[test]
fn the_test_hash_is_sha256() {
    let hex = |d: [u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(hex(sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(hex(sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(
        hex(sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

// ---------------------------------------------------------------------------
// issue: Issued. "A ticket holds the verb, a hash of the arguments, the
// requester's principal and task identity, the risk class, an expiry."

#[test]
fn issue_binds_requester_verb_risk_hash_and_times() {
    let mut h = Harness::new();
    let id = h.issue(AGENT, &[b"nginx"], 7 * SECOND, TTL, secret(1)).unwrap();
    let info = h.tickets.info(id).unwrap();
    assert_eq!(info.state, State::Issued);
    assert_eq!(info.asker, AGENT);
    assert_eq!(info.verb.as_bytes(), RESTART);
    assert_eq!(info.risk, risk(SYSTEM));
    // The ticket keeps what it hashed, for the presenter.
    assert_eq!((info.args.count(), info.args.get(0)), (1, Some(&b"nginx"[..])));
    assert_eq!(info.args_hash, restart_hash(b"nginx"));
    assert_eq!((info.issued_ns, info.expires_ns), (7 * SECOND, 7 * SECOND + TTL));
    assert!(h.token(id).is_none(), "no token before approval");
    let record = h.log.last().unwrap();
    assert_eq!(record.event, Event::Issued);
    let bound = Bound { asker: AGENT, verb: Verb::new(RESTART).unwrap(), risk: risk(SYSTEM), args_hash: restart_hash(b"nginx") };
    assert_eq!(record.bound, Some(bound));
    assert_eq!(record.actor(), Some(AGENT));
}

/// The hash is over the verb, the risk class and every argument with its
/// length: the test computes it a second way and gets the same 32 bytes.
#[test]
fn the_hash_is_sha256_of_the_canonical_bytes() {
    let mut h = Harness::new();
    let cases: [Proposal; 5] = [
        (b"svc.restart", 2, &[b"nginx"]),
        (b"fs.remove", 3, &[b"/home/user/notes.txt", b"because it is old"]),
        (b"proc.kill", 2, &[]),
        (b"a", 1, &[b"", b"", b"", b""]),
        (b"net.allow", 1, &[b"{\"port\": 22}"]),
    ];
    for (n, (verb, class, args)) in cases.into_iter().enumerate() {
        let who = user(n as u32);
        let id = h.issue_through(who, 1, verb, class, args, 0, TTL, secret(n as u8)).unwrap();
        let info = h.tickets.info(id).unwrap();
        assert_eq!(info.args_hash, sha256(&canonical(verb, class, args)));
        assert_eq!(info.args.count(), args.len());
        for (i, arg) in args.iter().enumerate() {
            assert_eq!(info.args.get(i), Some(*arg));
        }
        h.withdraw(id, 0).unwrap();
    }
    // Known bytes, so that a program written from the document can check itself.
    assert_eq!(canonical(b"svc.restart", 2, &[b"nginx"]), b"\x0b\x00svc.restart\x02\x01\x00\x05\x00nginx");
}

#[test]
fn issue_refuses_what_cannot_be_shown() {
    let mut h = Harness::new();
    let s = secret(1);
    let issue = |h: &mut Harness, verb: &[u8], class: u32, args: &[&[u8]]| {
        h.issue_through(AGENT, AGENT_FILE, verb, class, args, 0, TTL, s)
    };
    for bad in [&b""[..], b"Restart", b"svc restart", b"svc/restart", b"svc.restart\0", &[b'v'; MAX_VERB_LEN + 1]] {
        assert_eq!(issue(&mut h, bad, SYSTEM, &[b"nginx"]), Err(Refusal::BadVerb), "{bad:?}");
    }
    // An action that only observes needs no consent, and there are three classes.
    for class in [0, 4, 255, u32::MAX] {
        assert_eq!(issue(&mut h, RESTART, class, &[b"nginx"]), Err(Refusal::BadRisk));
    }
    assert_eq!(issue(&mut h, RESTART, SYSTEM, &[&b"a"[..]; 5]), Err(Refusal::WrongArgumentCount));
    // Refuse instead of truncate.
    assert_eq!(issue(&mut h, RESTART, SYSTEM, &[&[b'x'; MAX_ARG_LEN + 1]]), Err(Refusal::ArgumentTooLong));
    for bad in [&b"ng\ninx"[..], b"\x1b[2J", b"\x7f", b"caf\xc3\xa9", b"\0", b"tab\there"] {
        assert_eq!(issue(&mut h, RESTART, SYSTEM, &[bad]), Err(Refusal::ArgumentNotShowable), "{bad:?}");
    }
    assert!(h.log.is_empty(), "a refused issue writes no record and makes no ticket");
    assert!(issue(&mut h, RESTART, SYSTEM, &[&[b'x'; MAX_ARG_LEN]]).is_ok());
}

#[test]
fn issue_refuses_a_bad_requester_life_or_secret() {
    let mut h = Harness::new();
    let s = secret(1);
    let nobody = Requester { ident: 0, ..AGENT };
    assert_eq!(h.issue(nobody, &[b"a"], 0, TTL, s), Err(Refusal::BadRequester));
    assert_eq!(h.issue(AGENT, &[b"a"], 0, MIN_TTL_NS - 1, s), Err(Refusal::BadExpiry));
    assert_eq!(h.issue(AGENT, &[b"a"], 0, MAX_TTL_NS + 1, s), Err(Refusal::BadExpiry));
    assert_eq!(h.issue(AGENT, &[b"a"], u64::MAX - 1, MIN_TTL_NS, s), Err(Refusal::BadExpiry));
    assert_eq!(h.issue(AGENT, &[b"a"], 0, TTL, [0; SECRET_BYTES]), Err(Refusal::WeakSecret));
    assert!(h.log.is_empty());
    let shortest = h.issue(AGENT, &[b"a"], 0, MIN_TTL_NS, s).unwrap();
    h.withdraw(shortest, 0).unwrap();
    assert!(h.issue(AGENT, &[b"a"], 0, MAX_TTL_NS, s).is_ok());
}

// ---------------------------------------------------------------------------
// show: Issued -> Shown

#[test]
fn show_puts_one_card_up_at_a_time() {
    let mut h = Harness::new();
    let a = h.issue(user(1), &[b"a"], 0, TTL, secret(1)).unwrap();
    let b = h.issue(user(2), &[b"b"], 0, TTL, secret(2)).unwrap();
    assert_eq!(h.tickets.next_to_show(), Some(a));
    h.show(a, SECOND).unwrap();
    assert_eq!((h.state(a), h.tickets.shown(), h.tickets.next_to_show()), (Some(State::Shown), Some(a), None));
    assert_eq!(h.log.last().unwrap().event, Event::Shown { by: PROMPT });
    assert_eq!(h.show(b, SECOND), Err(Refusal::Busy));
    assert_eq!(h.show(a, SECOND), Err(Refusal::NotIssued));
    assert_eq!(h.show(TicketId(99), SECOND), Err(Refusal::UnknownTicket));
    h.deny(a, 2 * SECOND).unwrap();
    assert_eq!(h.tickets.next_to_show(), Some(b));
    h.show(b, 2 * SECOND).unwrap();
}

#[test]
fn show_refuses_every_state_but_issued() {
    for state in [State::Approved, State::Denied, State::Withdrawn, State::Redeemed] {
        let mut h = Harness::new();
        let id = to_state(&mut h, state);
        assert_eq!(h.show(id, 2 * SECOND), Err(Refusal::NotIssued), "{state:?}");
        assert_eq!(h.state(id), Some(state));
    }
}

// ---------------------------------------------------------------------------
// answer: Shown -> Approved | Denied

#[test]
fn answer_approves_or_denies_a_card_before_the_user() {
    let mut h = Harness::new();
    let yes = h.issue(user(1), &[b"a"], 0, TTL, secret(1)).unwrap();
    let no = h.issue(user(2), &[b"b"], 0, TTL, secret(2)).unwrap();
    h.show(yes, 0).unwrap();
    h.approve(yes, SECOND).unwrap();
    assert_eq!(h.state(yes), Some(State::Approved));
    assert_eq!(h.log.last().unwrap().event, Event::Approved { by: PROMPT });
    assert!(h.token(yes).is_some(), "approval mints the token");
    h.show(no, SECOND).unwrap();
    h.deny(no, SECOND).unwrap();
    assert_eq!(h.state(no), Some(State::Denied));
    assert_eq!(h.log.last().unwrap().event, Event::Denied { by: PROMPT });
    assert!(h.token(no).is_none());
}

#[test]
fn answer_refuses_every_state_but_shown() {
    for state in [State::Issued, State::Approved, State::Denied, State::Withdrawn, State::Redeemed] {
        let mut h = Harness::new();
        let id = to_state(&mut h, state);
        assert_eq!(h.approve(id, 2 * SECOND), Err(Refusal::NotShown), "{state:?}");
        assert_eq!(h.deny(id, 2 * SECOND), Err(Refusal::NotShown), "{state:?}");
        assert_eq!(h.state(id), Some(state));
    }
    let mut h = Harness::new();
    assert_eq!(h.approve(TicketId(5), 0), Err(Refusal::UnknownTicket));
}

// ---------------------------------------------------------------------------
// withdraw, abandon: any live state -> Withdrawn. A redeemed ticket is never
// withdrawn.

#[test]
fn withdraw_takes_back_a_live_ticket_and_nothing_else() {
    for state in [State::Issued, State::Shown, State::Approved] {
        let mut h = Harness::new();
        let id = to_state(&mut h, state);
        h.withdraw(id, 2 * SECOND).unwrap();
        assert_eq!(h.state(id), Some(State::Withdrawn), "{state:?}");
        assert_eq!(h.log.last().unwrap().event, Event::Withdrawn);
        assert!(h.token(id).is_none());
        assert_eq!(h.tickets.shown(), None);
    }
    for state in [State::Denied, State::Withdrawn, State::Redeemed, State::Expired] {
        let mut h = Harness::new();
        let id = to_state(&mut h, state);
        assert_eq!(h.withdraw(id, 2 * SECOND), Err(Refusal::AlreadyFinal), "{state:?}");
        assert_eq!(h.state(id), Some(state));
    }
    let mut h = Harness::new();
    assert_eq!(h.withdraw(TicketId(1), 0), Err(Refusal::UnknownTicket));
}

/// When the file a ticket was issued through is closed, the ticket is
/// withdrawn by the kernel on the requester's behalf, and only tickets of
/// that file.
#[test]
fn abandon_withdraws_the_tickets_of_a_closed_file_only() {
    for state in [State::Issued, State::Shown, State::Approved] {
        let mut h = Harness::new();
        let id = to_state(&mut h, state);
        assert_eq!(h.tickets.owned_live(AGENT_FILE + 1), None);
        assert_eq!(h.abandon(id, AGENT_FILE + 1, 2 * SECOND), Err(Refusal::NotRequester));
        assert_eq!(h.state(id), Some(state));
        assert_eq!(h.tickets.owned_live(AGENT_FILE), Some(id));
        h.abandon(id, AGENT_FILE, 2 * SECOND).unwrap();
        assert_eq!(h.state(id), Some(State::Withdrawn), "{state:?}");
        assert_eq!(h.tickets.owned_live(AGENT_FILE), None);
        // Nobody is left to ask: the ticket is forgotten with its file.
        assert_eq!(h.tickets.forget(AGENT_FILE + 1), 0);
        assert_eq!(h.tickets.forget(AGENT_FILE), 1);
        assert!(h.tickets.info(id).is_none());
    }
    for state in [State::Denied, State::Withdrawn, State::Redeemed, State::Expired] {
        let mut h = Harness::new();
        let id = to_state(&mut h, state);
        assert_eq!(h.tickets.owned_live(AGENT_FILE), None, "a final ticket is not live");
        assert_eq!(h.abandon(id, AGENT_FILE, 2 * SECOND), Err(Refusal::AlreadyFinal), "{state:?}");
        assert_eq!(h.state(id), Some(state));
    }
}

// ---------------------------------------------------------------------------
// The deadline

#[test]
fn the_timer_expires_every_live_ticket_past_its_deadline_oldest_first() {
    let mut h = Harness::new();
    let late = h.issue(user(1), &[b"a"], SECOND, TTL, secret(1)).unwrap();
    let early = h.issue(user(5), &[b"b"], 0, TTL, secret(2)).unwrap();
    let done = h.issue(user(6), &[b"c"], 0, TTL, secret(3)).unwrap();
    h.withdraw(done, 0).unwrap();
    assert_eq!(h.tickets.next_deadline(), Some(TTL));
    assert!(h.expire(TTL - 1).is_empty(), "live while now < expires");
    assert_eq!(h.expire(TTL + SECOND), [late, early]);
    assert_eq!(h.state(done), Some(State::Withdrawn), "a final ticket does not expire");
    assert_eq!(h.tickets.next_deadline(), None);
}

#[test]
fn every_call_expires_a_ticket_past_its_deadline_before_the_timer_does() {
    for state in [State::Issued, State::Shown, State::Approved] {
        let after = 2 * SECOND + TTL;
        let calls: [CallOn; 5] = [
            &|h, id| h.show(id, after),
            &|h, id| h.approve(id, after),
            &|h, id| h.withdraw(id, after),
            &|h, id| h.abandon(id, AGENT_FILE, after),
            &|h, id| {
                let token = token_for(id, secret(1));
                h.redeem(&token, RESTART, &restart_hash(b"nginx"), GATE, after).map(|_| ())
            },
        ];
        for call in calls {
            let mut h = Harness::new();
            let id = to_state(&mut h, state);
            assert_eq!(call(&mut h, id), Err(Refusal::Expired), "{state:?}");
            assert_eq!(h.state(id), Some(State::Expired));
            assert_eq!(h.log.last().unwrap().after, Some(State::Expired));
        }
    }
}

#[test]
fn the_deadline_itself_is_too_late() {
    let mut h = Harness::new();
    let id = h.approved(b"nginx", 0, MIN_TTL_NS, 1);
    let t = token(&h, id);
    assert_eq!(h.redeem(&t, RESTART, &restart_hash(b"nginx"), GATE, MIN_TTL_NS).err(), Some(Refusal::Expired));
    let mut h = Harness::new();
    let id = h.approved(b"nginx", 0, MIN_TTL_NS, 1);
    let t = token(&h, id);
    assert!(h.redeem(&t, RESTART, &restart_hash(b"nginx"), GATE, MIN_TTL_NS - 1).is_ok());
}

/// The requester is not handed a token it could no longer use: past the
/// deadline there is none, even before the expiry has been recorded.
#[test]
fn poll_gives_no_token_past_the_deadline() {
    let mut h = Harness::new();
    let id = h.approved(b"nginx", 0, MIN_TTL_NS, 1);
    assert!(h.poll(id, &AGENT, MIN_TTL_NS - 1).unwrap().token.is_some());
    let late = h.poll(id, &AGENT, MIN_TTL_NS).unwrap();
    assert_eq!((late.state, late.expires_ns), (State::Approved, MIN_TTL_NS));
    assert!(late.token.is_none());
}

// ---------------------------------------------------------------------------
// redeem: Approved -> Redeemed

#[test]
fn redeem_grants_once() {
    let mut h = Harness::new();
    let id = h.approved(b"nginx", 0, TTL, 1);
    let t = token(&h, id);
    let grant = h.redeem(&t, RESTART, &restart_hash(b"nginx"), GATE, SECOND).unwrap();
    assert_eq!((grant.ticket(), grant.asker(), grant.verb().as_bytes(), grant.risk()), (id, AGENT, RESTART, risk(SYSTEM)));
    assert_eq!(h.state(id), Some(State::Redeemed));
    assert!(h.token(id).is_none());
    assert_eq!(h.log.last().unwrap().event, Event::Redeemed { by: GATE });
    // A redeemed ticket is never withdrawn.
    assert_eq!(h.withdraw(id, SECOND), Err(Refusal::AlreadyFinal));
    assert_eq!(h.abandon(id, AGENT.ident, SECOND), Err(Refusal::AlreadyFinal));
}

/// Each wrong part of a redemption is its own refusal, and each burns the
/// approved ticket.
#[test]
fn a_wrong_redemption_is_refused_and_burns_the_ticket() {
    let right = restart_hash(b"nginx");
    let cases: [(&str, Refusal, Attempt); 3] = [
        ("token", Refusal::WrongToken, &|id| (token_for(id, secret(2)), RESTART, right)),
        ("verb", Refusal::WrongVerb, &|id| (token_for(id, secret(1)), b"svc.stop", right)),
        ("hash", Refusal::WrongHash, &|id| (token_for(id, secret(1)), RESTART, restart_hash(b"sshd"))),
    ];
    for (what, refusal, attempt) in cases {
        let mut h = Harness::new();
        let id = h.approved(b"nginx", 0, TTL, 1);
        let (t, verb, hash) = attempt(id);
        assert_eq!(h.redeem(&t, verb, &hash, GATE, SECOND).err(), Some(refusal), "{what}");
        assert_eq!(h.state(id), Some(State::Withdrawn), "{what}");
        assert_eq!(h.log.last().unwrap().event, Event::RedeemRefused { by: GATE, why: refusal });
        // The right attempt now finds nothing to redeem.
        let good = token_for(id, secret(1));
        assert_eq!(h.redeem(&good, RESTART, &right, GATE, SECOND).err(), Some(Refusal::NotApproved), "{what}");
    }
}

/// When several parts are wrong, the token is judged first: a caller that
/// does not hold the token learns nothing about the verb or the hash.
#[test]
fn a_wrong_token_is_reported_before_a_wrong_verb_or_hash() {
    let mut h = Harness::new();
    let id = h.approved(b"nginx", 0, TTL, 1);
    let wrong = token_for(id, secret(9));
    assert_eq!(h.redeem(&wrong, b"svc.stop", &[0; 32], GATE, SECOND).err(), Some(Refusal::WrongToken));
    let mut h = Harness::new();
    let id = h.approved(b"nginx", 0, TTL, 1);
    let right = token(&h, id);
    assert_eq!(h.redeem(&right, b"svc.stop", &[0; 32], GATE, SECOND).err(), Some(Refusal::WrongVerb));
}

#[test]
fn redeem_refuses_a_ticket_that_is_not_approved_and_leaves_it_alone() {
    let hash = restart_hash(b"nginx");
    for (state, refusal) in [
        (State::Issued, Refusal::NotApproved),
        (State::Shown, Refusal::NotApproved),
        (State::Denied, Refusal::NotApproved),
        (State::Withdrawn, Refusal::NotApproved),
        (State::Expired, Refusal::Expired),
        (State::Redeemed, Refusal::AlreadyRedeemed),
    ] {
        let mut h = Harness::new();
        let id = to_state(&mut h, state);
        let t = token_for(id, secret(1));
        assert_eq!(h.redeem(&t, RESTART, &hash, GATE, 2 * SECOND).err(), Some(refusal), "{state:?}");
        assert_eq!(h.state(id), Some(state), "{state:?}");
        assert_eq!(h.log.last().unwrap().after, Some(state));
    }
    let mut h = Harness::new();
    let t = token_for(TicketId(3), secret(1));
    assert_eq!(h.redeem(&t, RESTART, &hash, GATE, 0).err(), Some(Refusal::UnknownTicket));
    let record = h.log.last().unwrap();
    assert_eq!((record.ticket, record.bound, record.after), (TicketId(3), None, None));
    assert_eq!(record.subject(), Some(GATE));
}

// ---------------------------------------------------------------------------
// release

#[test]
fn release_forgets_a_final_ticket_only() {
    for state in [State::Issued, State::Shown, State::Approved] {
        let mut h = Harness::new();
        let id = to_state(&mut h, state);
        assert_eq!(h.release(id), Err(Refusal::StillLive));
    }
    for state in [State::Denied, State::Expired, State::Withdrawn, State::Redeemed] {
        let mut h = Harness::new();
        let id = to_state(&mut h, state);
        let records = h.log.len();
        h.release(id).unwrap();
        assert!(h.tickets.info(id).is_none());
        assert_eq!(h.poll(id, &AGENT, 0).err(), Some(Refusal::UnknownTicket));
        assert_eq!(h.log.len(), records, "release writes no record");
        assert_eq!(h.release(id), Err(Refusal::UnknownTicket));
    }
}

// ---------------------------------------------------------------------------
// The audit entry: written before each transition takes effect

#[test]
fn every_transition_has_its_record_in_order() {
    let mut h = Harness::new();
    let id = h.approved(b"nginx", 0, TTL, 1);
    let t = token(&h, id);
    h.redeem(&t, RESTART, &restart_hash(b"nginx"), GATE, SECOND).unwrap();
    let _ = h.redeem(&t, RESTART, &restart_hash(b"nginx"), GATE, SECOND);
    assert_eq!(
        kinds(&h.log),
        ["consent.issued", "consent.shown", "consent.approved", "consent.redeemed", "consent.redeem_refused"]
    );
    // Whom each entry is filed under: the party whose call it was.
    let subjects: Vec<_> = h.log.iter().map(|r| r.subject().unwrap()).collect();
    assert_eq!(subjects, [AGENT, PROMPT, PROMPT, GATE, GATE]);
}

/// A step whose record could not be written is dropped, and then nothing has
/// happened: the same call can be made again and decides the same.
#[test]
fn a_step_that_is_not_committed_leaves_no_trace() {
    let mut h = Harness::new();
    let id = h.issue(AGENT, &[b"nginx"], 0, TTL, secret(1)).unwrap();
    for _ in 0..3 {
        drop(h.tickets.show(id, PROMPT, SECOND).unwrap());
        assert_eq!(h.state(id), Some(State::Issued));
    }
    h.show(id, SECOND).unwrap();
    h.approve(id, SECOND).unwrap();
    let t = token(&h, id);
    for _ in 0..3 {
        // Even a wrong attempt burns nothing until it is committed.
        drop(h.tickets.redeem(&t, b"svc.stop", &[0; 32], GATE, SECOND));
        assert_eq!(h.state(id), Some(State::Approved));
    }
    assert!(h.redeem(&t, RESTART, &restart_hash(b"nginx"), GATE, SECOND).is_ok());
}

/// The payload, byte by byte, for a refused redemption.
#[test]
fn a_record_packs_into_one_payload_byte_for_byte() {
    let asker = Requester { principal: 0x0102_0304_0506_0708, ident: 0x1112_1314_1516_1718, acts_for: 0x0a0b_0c0d, flags: 1, pid: 77 };
    let by = Requester { principal: 0, ident: 0x2122_2324_2526_2728, acts_for: 0, flags: 0, pid: 1 };
    let mut hash = [0u8; 32];
    for (i, b) in hash.iter_mut().enumerate() {
        *b = 0x80 + i as u8;
    }
    let record = Record {
        event: Event::RedeemRefused { by, why: Refusal::WrongHash },
        at_ns: 0x1122_3344_5566_7788,
        ticket: TicketId(0xdead_beef),
        bound: Some(Bound { asker, verb: Verb::new(b"svc.restart").unwrap(), risk: risk(3), args_hash: hash }),
        after: Some(State::Withdrawn),
    };
    assert_eq!(record.kind(), Kind::RedeemRefused);
    assert_eq!(record.subject(), Some(by));
    let mut want = Vec::new();
    want.extend_from_slice(&[0xef, 0xbe, 0xad, 0xde]);
    want.push(State::Withdrawn.code());
    want.push(Refusal::WrongHash.code());
    want.push(3);
    want.push(11);
    want.extend_from_slice(b"svc.restart");
    want.extend_from_slice(&[0; 21]);
    want.extend_from_slice(&hash);
    want.extend_from_slice(&[0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]);
    want.extend_from_slice(&[0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11]);
    want.extend_from_slice(&[0x0d, 0x0c, 0x0b, 0x0a]);
    want.extend_from_slice(&[1, 0, 0, 0]);
    want.extend_from_slice(&[0x28, 0x27, 0x26, 0x25, 0x24, 0x23, 0x22, 0x21]);
    assert_eq!(record.packed().to_vec(), want);
    assert_eq!(want.len(), PACKED_BYTES);
    check_packed(&record);
}

#[test]
fn a_redemption_naming_no_ticket_packs_with_zeros() {
    let record = Record {
        event: Event::RedeemRefused { by: GATE, why: Refusal::UnknownTicket },
        at_ns: 5,
        ticket: TicketId(77),
        bound: None,
        after: None,
    };
    let mut want = [0u8; PACKED_BYTES];
    want[0] = 77;
    want[5] = Refusal::UnknownTicket.code();
    want[96..104].copy_from_slice(&GATE.ident.to_le_bytes());
    assert_eq!(record.packed(), want);
    check_packed(&record);
}

/// Every state, refusal and kind has its own nonzero number; zero is kept
/// for "none".
#[test]
fn codes_are_distinct_and_nonzero() {
    let states: std::collections::BTreeSet<u8> = ALL_STATES.iter().map(|s| s.code()).collect();
    assert_eq!(states.len(), ALL_STATES.len());
    assert!(!states.contains(&0));
    let refusals: std::collections::BTreeSet<u8> = ALL_REFUSALS.iter().map(|r| r.code()).collect();
    assert_eq!(refusals.len(), ALL_REFUSALS.len());
    assert!(!refusals.contains(&0));
    let kinds: std::collections::BTreeSet<u32> = ALL_KINDS.iter().map(|k| k.code()).collect();
    assert_eq!(kinds.len(), ALL_KINDS.len());
    assert!(!kinds.contains(&0));
    let names: std::collections::BTreeSet<&str> = ALL_KINDS.iter().map(|k| k.name()).collect();
    assert_eq!(names.len(), ALL_KINDS.len());
    // The states a program sees are numbered as the interface header says.
    assert_eq!(ALL_STATES.map(State::code), [1, 2, 3, 4, 5, 6, 7]);
}

/// The packing keeps every field it promises, for every kind of record and
/// the extreme values.
#[test]
fn the_packing_loses_nothing_it_keeps() {
    let extremes = [
        Requester { principal: u64::MAX, ident: u64::MAX, acts_for: u32::MAX, flags: u32::MAX, pid: i32::MAX },
        Requester { principal: 0, ident: 1, acts_for: 0, flags: 0, pid: 1 },
    ];
    let events = |by: Requester| {
        let mut all = vec![
            Event::Issued,
            Event::Shown { by },
            Event::Approved { by },
            Event::Denied { by },
            Event::Expired,
            Event::Withdrawn,
            Event::Redeemed { by },
            Event::Displaced { by },
        ];
        all.extend(ALL_REFUSALS.iter().map(|&why| Event::RedeemRefused { by, why }));
        all
    };
    let verbs = [Verb::new(b"a").unwrap(), Verb::new(&[b'z'; MAX_VERB_LEN]).unwrap()];
    for asker in extremes {
        for by in extremes {
            for event in events(by) {
                for after in ALL_STATES {
                    for (hash, verb) in [[0u8; 32], [0xff; 32]].into_iter().zip(verbs) {
                        for class in 1..=3 {
                            let bound = Some(Bound { asker, verb, risk: risk(class), args_hash: hash });
                            check_packed(&Record { event, at_ns: u64::MAX, ticket: TicketId(u32::MAX), bound, after: Some(after) });
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------

/// A fresh ticket for a restart of "nginx" with `secret(1)`, by the agent
/// through its file, at time 0 with [`TTL`], brought to `state` by the
/// ordinary calls at time 1 s.
fn to_state(h: &mut Harness, state: State) -> TicketId {
    let id = h.issue_through(AGENT, AGENT_FILE, RESTART, SYSTEM, &[b"nginx"], 0, TTL, secret(1)).unwrap();
    let t = SECOND;
    match state {
        State::Issued => {}
        State::Shown => h.show(id, t).unwrap(),
        State::Approved => {
            h.show(id, t).unwrap();
            h.approve(id, t).unwrap();
        }
        State::Denied => {
            h.show(id, t).unwrap();
            h.deny(id, t).unwrap();
        }
        State::Withdrawn => h.withdraw(id, t).unwrap(),
        State::Expired => assert_eq!(h.expire(TTL), [id]),
        State::Redeemed => {
            h.show(id, t).unwrap();
            h.approve(id, t).unwrap();
            let token = h.token(id).unwrap();
            h.redeem(&token, RESTART, &restart_hash(b"nginx"), GATE, t).unwrap();
        }
    }
    assert_eq!(h.state(id), Some(state));
    id
}
