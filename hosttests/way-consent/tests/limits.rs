// SPDX-License-Identifier: GPL-3.0-or-later

//! The limits carried from the old WayOS tree: one waiting ticket per user,
//! four waiting in all, eight in the table, three per user and minute, a
//! life of at most 120 seconds, and how long a settled ticket is kept.

mod common;

use common::*;
use way_consent_host::limits::{
    KEEP_NS, MAX_TICKETS, MAX_TTL_NS, MAX_WAITING, MAX_WAITING_PER_USER, RATE_ISSUES, RATE_USERS, RATE_WINDOW_NS,
};
use way_consent_host::table::{Refusal, Requester, State};

const TTL: u64 = 60 * SECOND;

#[test]
fn one_user_has_one_ticket_waiting() {
    assert_eq!(MAX_WAITING_PER_USER, 1);
    let mut h = Harness::new();
    let first = h.issue(AGENT, &[b"a"], 0, TTL, secret(1)).unwrap();
    assert_eq!(h.issue(AGENT, &[b"b"], 0, TTL, secret(2)), Err(Refusal::AskerLimit));
    // The limit is the user's: another process, or another agent, of the
    // same user is refused too.
    let same_user = Requester { principal: 99, ident: 4242, pid: 999, ..AGENT };
    assert_eq!(h.issue(same_user, &[b"b"], 0, TTL, secret(2)), Err(Refusal::AskerLimit));
    // Still waiting while its card is before the user.
    h.show(first, 0).unwrap();
    assert_eq!(h.issue(AGENT, &[b"b"], 0, TTL, secret(2)), Err(Refusal::AskerLimit));
    // Another user is not affected.
    assert!(h.issue(user(5), &[b"b"], 0, TTL, secret(3)).is_ok());
    // Answered: the user may be asked the next question.
    h.approve(first, 0).unwrap();
    let second = h.issue(AGENT, &[b"b"], 0, TTL, secret(4)).unwrap();
    assert_eq!((h.state(first), h.state(second)), (Some(State::Approved), Some(State::Issued)));
}

#[test]
fn every_way_out_of_waiting_frees_the_users_place() {
    type Leave = fn(&mut Harness, way_consent_host::token::TicketId);
    let ways: [(&str, Leave); 5] = [
        ("approved", |h, id| {
            h.show(id, SECOND).unwrap();
            h.approve(id, SECOND).unwrap();
        }),
        ("denied", |h, id| {
            h.show(id, SECOND).unwrap();
            h.deny(id, SECOND).unwrap();
        }),
        ("withdrawn", |h, id| h.withdraw(id, SECOND).unwrap()),
        ("abandoned", |h, id| h.abandon(id, AGENT.ident, SECOND).unwrap()),
        ("expired", |h, id| assert_eq!(h.expire(MAX_TTL_NS), [id])),
    ];
    for (what, leave) in ways {
        let mut h = Harness::new();
        let id = h.issue(AGENT, &[b"a"], 0, TTL, secret(1)).unwrap();
        assert_eq!(h.issue(AGENT, &[b"b"], SECOND, TTL, secret(2)), Err(Refusal::AskerLimit), "{what}");
        leave(&mut h, id);
        assert!(h.issue(AGENT, &[b"b"], MAX_TTL_NS, TTL, secret(2)).is_ok(), "{what}");
    }
}

#[test]
fn four_tickets_wait_at_once_over_all_users() {
    let mut h = Harness::new();
    let ids: Vec<_> = (0..MAX_WAITING as u32).map(|n| h.issue(user(n), &[b"a"], 0, TTL, secret(n as u8)).unwrap()).collect();
    assert_eq!(h.issue(user(50), &[b"a"], 0, TTL, secret(9)), Err(Refusal::WaitingLimit));
    // A waiting ticket is never pushed out to make room.
    for id in &ids {
        assert_eq!(h.state(*id), Some(State::Issued));
    }
    h.show(ids[0], 0).unwrap();
    assert_eq!(h.issue(user(50), &[b"a"], 0, TTL, secret(9)), Err(Refusal::WaitingLimit));
    h.deny(ids[0], 0).unwrap();
    assert!(h.issue(user(50), &[b"a"], 0, TTL, secret(9)).is_ok());
    assert_eq!(h.tickets.waiting().iter().flatten().count(), MAX_WAITING);
}

#[test]
fn the_table_holds_eight_tickets_and_never_pushes_one_out() {
    let mut h = Harness::new();
    let mut ids = Vec::new();
    for n in 0..MAX_TICKETS as u32 {
        ids.push(h.approved_for(user(n), b"a", 0, TTL, n as u8));
    }
    let late = user(77);
    assert_eq!(h.issue(late, &[b"a"], 0, TTL, secret(1)), Err(Refusal::TableFull));
    for id in &ids {
        assert_eq!(h.state(*id), Some(State::Approved));
    }
    // Freed when a final ticket is forgotten, and only then.
    h.withdraw(ids[3], 0).unwrap();
    assert_eq!(h.issue(late, &[b"a"], 0, TTL, secret(1)), Err(Refusal::TableFull));
    h.release(ids[3]).unwrap();
    // A ninth user within the minute is now held back by the rate limit's
    // own memory of eight users; one of the eight takes the free place.
    assert_eq!(h.issue(late, &[b"a"], 0, TTL, secret(1)), Err(Refusal::RateLimit));
    assert!(h.issue(user(3), &[b"a"], 0, TTL, secret(1)).is_ok());
}

#[test]
fn a_user_is_issued_three_tickets_a_minute() {
    let mut h = Harness::new();
    let ask = |h: &mut Harness, now: u64| {
        let id = h.issue(AGENT, &[b"a"], now, TTL, secret(1))?;
        h.withdraw(id, now).unwrap();
        h.release(id).unwrap();
        Ok::<(), Refusal>(())
    };
    for n in 0..RATE_ISSUES as u64 {
        ask(&mut h, n * SECOND).unwrap();
    }
    assert_eq!(ask(&mut h, 3 * SECOND), Err(Refusal::RateLimit));
    assert_eq!(ask(&mut h, RATE_WINDOW_NS - 1), Err(Refusal::RateLimit));
    // Another process of the same user shares the limit; another user does not.
    let same_user = Requester { ident: 31337, ..AGENT };
    assert_eq!(h.issue(same_user, &[b"a"], 3 * SECOND, TTL, secret(1)), Err(Refusal::RateLimit));
    let other = h.issue(user(5), &[b"a"], 3 * SECOND, TTL, secret(1)).unwrap();
    h.withdraw(other, 3 * SECOND).unwrap();
    // A minute after the first of the three, the fourth is issued.
    ask(&mut h, RATE_WINDOW_NS).unwrap();
    assert_eq!(ask(&mut h, RATE_WINDOW_NS), Err(Refusal::RateLimit));
    assert!(h.log.iter().all(|r| r.refusal().is_none()), "a refused issue leaves no record");
}

/// What is counted is tickets issued, not requests made: a refused request
/// and a request whose record could not be written cost nothing.
#[test]
fn only_an_issued_ticket_counts_against_the_rate() {
    let mut h = Harness::new();
    let request = way_consent_host::table::Request { verb: RESTART, risk: SYSTEM, args: &[b"a"] };
    for _ in 0..20 {
        assert_eq!(h.issue(AGENT, &[b"\n"], 0, TTL, secret(1)), Err(Refusal::ArgumentNotShowable));
        drop(h.tickets.issue(AGENT, 1, &request, 0, TTL, secret(1)).unwrap());
    }
    for n in 0..RATE_ISSUES as u8 {
        let id = h.issue(AGENT, &[b"a"], 0, TTL, secret(n)).unwrap();
        h.withdraw(id, 0).unwrap();
    }
    assert_eq!(h.issue(AGENT, &[b"a"], 0, TTL, secret(1)), Err(Refusal::RateLimit));
}

/// The rate limit remembers eight users. A ninth is refused while all eight
/// were issued a ticket within the last minute.
#[test]
fn the_rate_limit_remembers_eight_users() {
    let mut h = Harness::new();
    for n in 0..RATE_USERS as u32 {
        let id = h.issue(user(n), &[b"a"], 0, TTL, secret(n as u8)).unwrap();
        h.withdraw(id, 0).unwrap();
        h.release(id).unwrap();
    }
    assert_eq!(h.issue(user(100), &[b"a"], SECOND, TTL, secret(1)), Err(Refusal::RateLimit));
    assert!(h.issue(user(100), &[b"a"], RATE_WINDOW_NS, TTL, secret(1)).is_ok());
}

#[test]
fn a_settled_ticket_is_kept_a_minute_for_its_requester() {
    let mut h = Harness::new();
    let denied = h.issue(user(1), &[b"a"], 0, TTL, secret(1)).unwrap();
    h.show(denied, SECOND).unwrap();
    h.deny(denied, 2 * SECOND).unwrap();
    let live = h.issue(user(2), &[b"b"], 0, MAX_TTL_NS, secret(2)).unwrap();
    let approved = h.approved_for(user(3), b"c", 0, MAX_TTL_NS, 3);

    assert_eq!(h.tickets.reap(2 * SECOND + KEEP_NS - 1), 0);
    assert_eq!(h.poll(denied, &user(1), 2 * SECOND + KEEP_NS - 1).unwrap().state, State::Denied);
    // Kept from the moment it was settled, not from when it was issued.
    assert_eq!(h.tickets.reap(2 * SECOND + KEEP_NS), 1);
    assert_eq!(h.poll(denied, &user(1), 2 * SECOND + KEEP_NS).err(), Some(Refusal::UnknownTicket));
    // A ticket that is not final is never reaped, however old.
    assert_eq!(h.tickets.reap(u64::MAX), 0);
    assert_eq!((h.state(live), h.state(approved)), (Some(State::Issued), Some(State::Approved)));
    // Each way of settling starts the minute.
    assert_eq!(h.expire(MAX_TTL_NS), [live, approved]);
    assert_eq!(h.tickets.reap(MAX_TTL_NS + KEEP_NS - 1), 0);
    assert_eq!(h.tickets.reap(MAX_TTL_NS + KEEP_NS), 2);
}

#[test]
fn a_redeemed_or_burnt_ticket_is_kept_a_minute_too() {
    let hash = restart_hash(b"nginx");
    let mut h = Harness::new();
    let good = h.approved_for(user(1), b"nginx", 0, TTL, 1);
    let burnt = h.approved_for(user(2), b"nginx", 0, TTL, 2);
    let token = h.token(good).unwrap();
    h.redeem(&token, RESTART, &hash, GATE, 10 * SECOND).unwrap();
    let wrong = token_for(burnt, secret(9));
    assert!(h.redeem(&wrong, RESTART, &hash, GATE, 20 * SECOND).is_err());
    assert_eq!(h.tickets.reap(10 * SECOND + KEEP_NS - 1), 0);
    assert_eq!(h.tickets.reap(10 * SECOND + KEEP_NS), 1);
    assert_eq!((h.state(good), h.state(burnt)), (None, Some(State::Withdrawn)));
    assert_eq!(h.tickets.reap(20 * SECOND + KEEP_NS), 1);
}

#[test]
fn closing_a_file_forgets_its_final_tickets_only() {
    let mut h = Harness::new();
    let mine_done = h.issue_through(user(1), 10, RESTART, SYSTEM, &[b"a"], 0, TTL, secret(1)).unwrap();
    h.withdraw(mine_done, 0).unwrap();
    let mine_live = h.issue_through(user(1), 10, RESTART, SYSTEM, &[b"b"], 0, TTL, secret(2)).unwrap();
    let other_done = h.issue_through(user(2), 11, RESTART, SYSTEM, &[b"c"], 0, TTL, secret(3)).unwrap();
    h.withdraw(other_done, 0).unwrap();

    assert_eq!(h.tickets.owned_live(10), Some(mine_live));
    assert_eq!(h.tickets.forget(10), 1);
    assert_eq!((h.state(mine_done), h.state(mine_live), h.state(other_done)), (None, Some(State::Issued), Some(State::Withdrawn)));
    // The device withdraws what is live, then forgets again.
    h.abandon(mine_live, 10, SECOND).unwrap();
    assert_eq!(h.tickets.owned_live(10), None);
    assert_eq!(h.tickets.forget(10), 1);
    assert_eq!((h.state(mine_live), h.state(other_done)), (None, Some(State::Withdrawn)));
}

/// The presenter's list: the waiting tickets, the oldest first, with the one
/// that is up marked.
#[test]
fn the_waiting_list_is_in_order_of_issue() {
    let mut h = Harness::new();
    let a = h.issue(user(1), &[b"a"], 0, TTL, secret(1)).unwrap();
    let b = h.issue(user(2), &[b"b"], 0, TTL, secret(2)).unwrap();
    let c = h.issue(user(3), &[b"c"], 0, TTL, secret(3)).unwrap();
    let list = |h: &Harness| h.tickets.waiting().iter().flatten().copied().collect::<Vec<_>>();
    assert_eq!(list(&h), [(a, State::Issued), (b, State::Issued), (c, State::Issued)]);
    h.show(a, 0).unwrap();
    assert_eq!(list(&h), [(a, State::Shown), (b, State::Issued), (c, State::Issued)]);
    h.approve(a, 0).unwrap();
    h.withdraw(b, 0).unwrap();
    assert_eq!(list(&h), [(c, State::Issued)]);
    // A place freed in the middle of the table does not disturb the order.
    let d = h.issue(user(4), &[b"d"], 0, TTL, secret(4)).unwrap();
    h.release(b).unwrap();
    let e = h.issue(user(5), &[b"e"], 0, TTL, secret(5)).unwrap();
    assert_eq!(list(&h), [(c, State::Issued), (d, State::Issued), (e, State::Issued)]);
}
