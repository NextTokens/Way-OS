// SPDX-License-Identifier: GPL-3.0-or-later

//! The one slot is shared between users (docs/review/redteam2.md, RT2-2).
//!
//! A shown card is sure of a turn; after it the card stays only while no
//! other user's card waits in line; the waiting cards go up in the order
//! their presenters first asked; a place in the line that nobody asks for
//! lapses. So no user, alone or with others, keeps the slot from another,
//! and one card is up at any moment throughout.

mod common;

use common::*;
use way_consent_host::audit::{Event, Kind};
use way_consent_host::limits::{LINE_KEEP_NS, MAX_TTL_NS, MAX_WAITING, MIN_TTL_NS, SHOW_TURN_NS};
use way_consent_host::table::{Refusal, State};
use way_consent_host::token::TicketId;

const TTL: u64 = MAX_TTL_NS;
const TURN: u64 = SHOW_TURN_NS;
/// The step of the simulated clocks below.
const TICK: u64 = SECOND / 4;

/// One ticket of user `uid`, issued at `now`.
fn ticket(h: &mut Harness, uid: u32, now: u64, ttl: u64) -> Result<TicketId, Refusal> {
    h.issue(user(uid), &[b"nginx"], now, ttl, secret(uid as u8))
}

#[test]
fn a_shown_card_is_sure_of_its_turn_and_then_gives_way() {
    let mut h = Harness::new();
    let a = ticket(&mut h, 1, 0, TTL).unwrap();
    let b = ticket(&mut h, 2, 0, TTL).unwrap();
    h.present(a, SECOND).unwrap();
    // Inside the turn there is one card, as ever, however often one asks.
    for now in [SECOND, 2 * SECOND, SECOND + TURN - 1] {
        assert_eq!(h.present(b, now), Err(Refusal::Busy));
        assert_eq!((h.state(a), h.state(b), h.tickets.shown()), (Some(State::Shown), Some(State::Issued), Some(a)));
    }
    let records = h.log.len();
    // The turn is over: the SHOW of the waiting card takes the slot.
    h.present(b, SECOND + TURN).unwrap();
    assert_eq!((h.state(a), h.state(b), h.tickets.shown()), (Some(State::Issued), Some(State::Shown), Some(b)));
    // Two changes, two records, the displacement first, both filed under the
    // presenter whose card went up.
    let [down, up] = &h.log[records..] else { panic!("{:?}", &h.log[records..]) };
    assert_eq!((down.event, down.ticket, down.after), (Event::Displaced { by: PROMPT }, a, Some(State::Issued)));
    assert_eq!((down.kind(), down.kind().name(), down.kind().code()), (Kind::Displaced, "consent.displaced", 9));
    assert_eq!((down.at_ns, down.subject(), down.bound.unwrap().asker), (SECOND + TURN, Some(PROMPT), user(1)));
    assert_eq!((up.event, up.ticket, up.after), (Event::Shown { by: PROMPT }, b, Some(State::Shown)));
    // The displaced card takes no answer; the ticket is what it was.
    assert_eq!(h.approve(a, SECOND + TURN), Err(Refusal::NotShown));
    assert_eq!(h.deny(a, SECOND + TURN), Err(Refusal::NotShown));
    let info = h.tickets.info(a).unwrap();
    assert_eq!((info.expires_ns, info.asker, info.args_hash), (TTL, user(1), restart_hash(b"nginx")));
    assert!(h.token(a).is_none());
    // It goes up again in its own turn, and is answered like any card.
    assert_eq!(h.present(a, SECOND + TURN), Err(Refusal::Busy));
    assert_eq!(h.present(a, SECOND + 2 * TURN - 1), Err(Refusal::Busy));
    h.present(a, SECOND + 2 * TURN).unwrap();
    assert_eq!((h.state(a), h.state(b)), (Some(State::Shown), Some(State::Issued)));
    h.approve(a, SECOND + 2 * TURN).unwrap();
    assert!(h.token(a).is_some());
    // The slot is free, and the card that was taken down is first for it.
    h.present(b, SECOND + 2 * TURN).unwrap();
}

#[test]
fn a_card_stays_up_while_nobody_asks_for_the_slot() {
    let mut h = Harness::new();
    let a = ticket(&mut h, 1, 0, TTL).unwrap();
    let b = ticket(&mut h, 2, 0, TTL).unwrap();
    h.present(a, 0).unwrap();
    // A waiting ticket whose presenter does not ask displaces nothing, and
    // neither does the passing of time.
    assert!(h.expire(TTL - 1).is_empty());
    assert_eq!((h.tickets.shown(), h.state(b)), (Some(a), Some(State::Issued)));
    h.approve(a, TTL - 1).unwrap();
    // With no card up there is nothing to take down.
    assert_eq!(h.displace(b, TTL - 1), Err(Refusal::Busy));
    assert_eq!(h.displace(TicketId(99), TTL - 1), Err(Refusal::UnknownTicket));
    assert_eq!(h.displace(a, TTL - 1), Err(Refusal::NotIssued));
    h.present(b, TTL - 1).unwrap();
    // A card does not take itself down, at any age.
    assert_eq!(h.displace(b, TTL - 1), Err(Refusal::NotIssued));
}

#[test]
fn a_card_past_its_deadline_leaves_by_expiring() {
    let mut h = Harness::new();
    let a = ticket(&mut h, 1, 0, MIN_TTL_NS).unwrap();
    let b = ticket(&mut h, 2, 0, TTL).unwrap();
    h.present(a, 0).unwrap();
    // The timer has not run: the card is up, inside its turn and past its
    // deadline. It expires, with that record, and the other card goes up.
    h.present(b, MIN_TTL_NS).unwrap();
    assert_eq!((h.state(a), h.state(b)), (Some(State::Expired), Some(State::Shown)));
    let last: Vec<_> = h.log[h.log.len() - 2..].iter().map(|r| (r.event, r.ticket)).collect();
    assert_eq!(last, [(Event::Expired, a), (Event::Shown { by: PROMPT }, b)]);
    // A waiting ticket past its deadline expires when its presenter asks.
    let c = ticket(&mut h, 3, MIN_TTL_NS, MIN_TTL_NS).unwrap();
    assert_eq!(h.present(c, MIN_TTL_NS), Err(Refusal::Busy));
    assert_eq!(h.displace(c, 2 * MIN_TTL_NS), Err(Refusal::Expired));
    assert_eq!(h.state(c), Some(State::Expired));
}

/// Clearing the slot is not being given it. The card that is up passes its
/// deadline while two cards wait; the presenter of the second asks first.
/// Its call expires the card that was up (`displace` is `Ok`: the slot is
/// free) and is still refused, because the first in line comes before it.
/// The device answers that call `EBUSY` with one record, the expiry.
#[test]
fn clearing_an_expired_card_from_behind_does_not_jump_the_line() {
    let mut h = Harness::new();
    let a = ticket(&mut h, 1, 0, MIN_TTL_NS).unwrap();
    let b = ticket(&mut h, 2, 0, TTL).unwrap();
    let c = ticket(&mut h, 3, 0, TTL).unwrap();
    h.present(a, 0).unwrap();
    // Both wait, the second user's card first, and keep their places.
    for now in (1..5).map(|n| n * SECOND) {
        assert_eq!(h.present(b, now), Err(Refusal::Busy));
        assert_eq!(h.present(c, now), Err(Refusal::Busy));
    }
    let (now, records) = (MIN_TTL_NS, h.log.len());
    assert_eq!((h.state(a), h.tickets.shown()), (Some(State::Shown), Some(a)));
    // The parts of the third user's SHOW, one by one.
    assert_eq!(h.show(c, now), Err(Refusal::Busy));
    h.line_up(c, now);
    assert_eq!(h.displace(c, now), Ok(()));
    assert_eq!(h.show(c, now), Err(Refusal::Busy));
    assert_eq!((h.state(a), h.state(b), h.state(c)), (Some(State::Expired), Some(State::Issued), Some(State::Issued)));
    assert_eq!(h.tickets.shown(), None);
    let new: Vec<_> = h.log[records..].iter().map(|r| (r.event, r.ticket)).collect();
    assert_eq!(new, [(Event::Expired, a)]);
    // The same call as the device serves it, a moment later: refused, with
    // no further record. The free slot is the second user's.
    assert_eq!(h.present(c, now + 1), Err(Refusal::Busy));
    assert_eq!(h.log.len(), records + 1);
    h.present(b, now + 2).unwrap();
    assert_eq!((h.state(b), h.state(c), h.tickets.shown()), (Some(State::Shown), Some(State::Issued), Some(b)));
    // And the third user's card is next, after that card's turn.
    assert_eq!(h.present(c, now + 3), Err(Refusal::Busy));
    h.present(c, now + 2 + TURN).unwrap();
}

/// Every presenter in `order` whose card waits asks once. Returns the card
/// that went up, if one did.
fn round(h: &mut Harness, order: &[TicketId], now: u64) -> Option<TicketId> {
    let mut went_up = None;
    for &id in order {
        if h.state(id) == Some(State::Issued) && h.present(id, now).is_ok() {
            assert_eq!(went_up, None, "two cards went up at once");
            went_up = Some(id);
        }
    }
    went_up
}

#[test]
fn the_slot_goes_round_in_the_order_the_presenters_asked() {
    let mut h = Harness::new();
    let ids: Vec<TicketId> = (1..=MAX_WAITING as u32).map(|uid| ticket(&mut h, uid, 0, TTL).unwrap()).collect();
    h.present(ids[0], 0).unwrap();
    // The presenters start to ask one second apart: the third card first,
    // then the second, then the fourth.
    let joins = [(ids[2], SECOND), (ids[1], 2 * SECOND), (ids[3], 3 * SECOND)];
    let mut went_up = vec![(ids[0], 0)];
    let mut now = 0;
    while now < 5 * TURN {
        now += SECOND;
        // Whoever joined last asks first, every second: being quick at the
        // moment a turn ends buys nothing.
        let mut order: Vec<TicketId> = joins.iter().filter(|&&(_, from)| now >= from).map(|&(id, _)| id).rev().collect();
        // The card that was up first asks again as soon as it is down.
        order.insert(0, ids[0]);
        if let Some(id) = round(&mut h, &order, now) {
            went_up.push((id, now));
        }
        assert!(h.tickets.shown().is_some());
    }
    // One turn each, in the order they asked; the first card, taken down at
    // 15 s, is behind all three and is up again after their turns.
    assert_eq!(
        went_up,
        [(ids[0], 0), (ids[2], TURN), (ids[1], 2 * TURN), (ids[3], 3 * TURN), (ids[0], 4 * TURN), (ids[2], 5 * TURN)]
    );
}

#[test]
fn a_place_in_the_line_lapses_when_its_presenter_stops_asking() {
    let mut h = Harness::new();
    let a = ticket(&mut h, 1, 0, TTL).unwrap();
    let b = ticket(&mut h, 2, 0, TTL).unwrap();
    let c = ticket(&mut h, 3, 0, TTL).unwrap();
    h.present(a, 0).unwrap();
    // b asks first and keeps asking until just before the turn ends, then
    // goes away; c asks later and keeps asking.
    let last_of_b = TURN - SECOND / 2;
    let mut now = SECOND;
    while now <= last_of_b {
        assert_eq!(h.present(b, now), Err(Refusal::Busy));
        assert_eq!(h.present(c, now + 1), Err(Refusal::Busy));
        now += SECOND / 2;
    }
    // The turn is over, but b's place still stands: c waits for it.
    assert_eq!(h.present(c, TURN), Err(Refusal::Busy));
    assert_eq!(h.present(c, last_of_b + LINE_KEEP_NS - 1), Err(Refusal::Busy));
    assert_eq!(h.tickets.shown(), Some(a));
    // Two seconds after b last asked its place is gone, and c takes the slot.
    h.present(c, last_of_b + LINE_KEEP_NS).unwrap();
    assert_eq!((h.state(a), h.state(b), h.state(c)), (Some(State::Issued), Some(State::Issued), Some(State::Shown)));
    // b comes back: it starts at the end of the line, behind a, which asked
    // again in the meantime.
    let later = last_of_b + LINE_KEEP_NS + TURN;
    assert_eq!(h.present(a, later - SECOND), Err(Refusal::Busy));
    assert_eq!(h.present(b, later), Err(Refusal::Busy));
    h.present(a, later).unwrap();
}

#[test]
fn a_free_slot_goes_to_the_line_first() {
    let mut h = Harness::new();
    let a = ticket(&mut h, 1, 0, TTL).unwrap();
    let b = ticket(&mut h, 2, 0, TTL).unwrap();
    h.present(a, 0).unwrap();
    assert_eq!(h.present(b, SECOND), Err(Refusal::Busy));
    assert_eq!(h.present(b, 2 * SECOND), Err(Refusal::Busy));
    // The first user's card is answered and that user asks again at once:
    // its new card is behind the card that waited.
    h.deny(a, 2 * SECOND).unwrap();
    let again = ticket(&mut h, 1, 2 * SECOND, TTL).unwrap();
    assert_eq!(h.present(again, 2 * SECOND), Err(Refusal::Busy));
    assert_eq!(h.tickets.shown(), None);
    h.present(b, 3 * SECOND).unwrap();
    // Without a line the free slot is anybody's, as it always was.
    h.deny(b, 3 * SECOND).unwrap();
    let c = ticket(&mut h, 3, 3 * SECOND + LINE_KEEP_NS, TTL).unwrap();
    h.present(c, 3 * SECOND + LINE_KEEP_NS).unwrap();
    assert_eq!(h.state(again), Some(State::Issued));
}

/// The second record of a displacement can be refused by the chain after the
/// first was taken: the slot is then free, and the presenter that cleared it
/// is first in line for it.
#[test]
fn a_displacement_whose_show_is_not_recorded_keeps_the_place() {
    let mut h = Harness::new();
    let a = ticket(&mut h, 1, 0, TTL).unwrap();
    let b = ticket(&mut h, 2, 0, TTL).unwrap();
    h.present(a, 0).unwrap();
    assert_eq!(h.show(b, TURN), Err(Refusal::Busy));
    h.line_up(b, TURN);
    // A displacement that is not committed has not happened.
    drop(h.tickets.displace(b, PROMPT, TURN).unwrap());
    assert_eq!((h.state(a), h.tickets.shown()), (Some(State::Shown), Some(a)));
    h.displace(b, TURN).unwrap();
    // Here the SHOWN record is refused and the call ends.
    drop(h.tickets.show(b, PROMPT, TURN).unwrap());
    assert_eq!((h.state(a), h.state(b), h.tickets.shown()), (Some(State::Issued), Some(State::Issued), None));
    assert_eq!(h.present(a, TURN), Err(Refusal::Busy));
    h.present(b, TURN + 1).unwrap();
}

#[test]
fn waiting_in_line_is_for_issued_tickets_only() {
    let mut h = Harness::new();
    let a = ticket(&mut h, 1, 0, TTL).unwrap();
    let b = ticket(&mut h, 2, 0, TTL).unwrap();
    let c = ticket(&mut h, 3, 0, MIN_TTL_NS).unwrap();
    h.present(a, 0).unwrap();
    // A card that is up, a finished ticket, a ticket past its deadline and a
    // number nobody has hold no place: the waiting card is not behind them.
    h.line_up(a, SECOND);
    h.line_up(c, MIN_TTL_NS);
    h.line_up(TicketId(99), SECOND);
    h.withdraw(c, SECOND).unwrap();
    h.line_up(c, SECOND);
    h.deny(a, SECOND).unwrap();
    h.line_up(a, SECOND);
    h.present(b, SECOND).unwrap();
}

/// What a simulated run saw of the victim's card.
struct Seen {
    /// When the victim's presenter first asked and when its card first went up.
    first: Option<(u64, u64)>,
    /// How long the victim's card was up in all.
    up_for: u64,
    /// The shortest stay of a victim's card that another card ended.
    shortest: u64,
}

/// One user against attackers that want the slot for themselves.
///
/// Everybody closes the file of a finished ticket at once, so the table's
/// own limit (eight tickets, `limits.rs`) stays out of this. The victim
/// (user 100) is issued a ticket whenever it has none and its
/// presenter asks once a second from `asks_from` on. Each attacker keeps a
/// ticket of `ttl` alive the same way and its presenter asks on every tick,
/// before the victim's; with `restart` an attacker withdraws a card that is
/// about to have had its turn and starts again with a new ticket; with
/// `stall` it stops asking when the card that is up is due and comes back as
/// late as its place in the line allows.
fn contest(attackers: &[u32], ttl: u64, restart: bool, stall: bool, until: u64) -> Seen {
    const VICTIM: u32 = 100;
    let asks_from = 2 * SECOND;
    let mut h = Harness::new();
    let mut seen = Seen { first: None, up_for: 0, shortest: u64::MAX };
    let mut first_ask = None;
    let mut cards: std::collections::BTreeMap<u32, TicketId> = std::collections::BTreeMap::new();
    // When the card that is up went up, and each attacker's last request.
    let mut up_since = 0;
    let mut asked: std::collections::BTreeMap<u32, u64> = std::collections::BTreeMap::new();
    let mut now = 0;
    while now < until {
        h.expire(now);
        for &uid in attackers.iter().chain([&VICTIM]) {
            h.tickets.forget(user(uid).ident);
        }
        let live = |h: &Harness, id: &TicketId| h.state(*id).is_some_and(|s| !s.is_final());
        for &uid in attackers.iter().chain([&VICTIM]) {
            if !cards.get(&uid).is_some_and(|id| live(&h, id)) {
                match ticket(&mut h, uid, now, if uid == VICTIM { TTL } else { ttl }) {
                    Ok(id) => drop(cards.insert(uid, id)),
                    Err(why) => assert!(matches!(why, Refusal::RateLimit | Refusal::AskerLimit), "{why:?}"),
                }
            }
        }
        let up_before = h.tickets.shown();
        for &uid in attackers {
            let Some(&id) = cards.get(&uid) else { continue };
            if restart && h.state(id) == Some(State::Shown) && now + TICK >= up_since + TURN {
                // Leave before anybody can take the card down, and come
                // straight back with a new ticket if the rate allows one.
                h.withdraw(id, now).unwrap();
                h.tickets.forget(user(uid).ident);
                if let Ok(id) = ticket(&mut h, uid, now, ttl) {
                    cards.insert(uid, id);
                }
            }
            let id = cards[&uid];
            if h.state(id) != Some(State::Issued) {
                continue;
            }
            let due = h.tickets.shown().is_none() || now >= up_since + TURN;
            let last = asked.get(&uid).copied();
            if stall && due && last.is_some_and(|last| now + TICK < last + LINE_KEEP_NS) {
                continue;
            }
            asked.insert(uid, now);
            if h.present(id, now).is_ok() {
                up_since = now;
            }
        }
        let victim = cards.get(&VICTIM).copied();
        if let Some(id) = victim.filter(|_| now >= asks_from && now % SECOND == 0) {
            if h.state(id) == Some(State::Issued) {
                first_ask.get_or_insert(now);
                if h.present(id, now).is_ok() {
                    up_since = now;
                    seen.first.get_or_insert((first_ask.unwrap(), now));
                }
            }
        }
        // One card at a time, and a card that another took down had its turn.
        let up = h.tickets.shown();
        if let (Some(before), Some(after)) = (up_before, up) {
            if before != after && h.state(before) == Some(State::Issued) && Some(before) == victim {
                seen.shortest = seen.shortest.min(now - h.log.iter().rev().find(|r| r.ticket == before && matches!(r.event, Event::Shown { .. })).unwrap().at_ns);
            }
        }
        if up.is_some() && up == victim {
            seen.up_for += TICK;
        }
        now += TICK;
    }
    // Every displacement in the run followed a whole turn.
    let mut shown_at = std::collections::BTreeMap::new();
    for record in &h.log {
        match record.event {
            Event::Shown { .. } => drop(shown_at.insert(record.ticket, record.at_ns)),
            Event::Displaced { .. } => assert!(record.at_ns - shown_at[&record.ticket] >= TURN, "{record:?}"),
            _ => {}
        }
    }
    seen
}

/// RT2-2 as the red team ran it, and harder: one user re-issues and re-shows
/// for ever, with short tickets or long ones, also leaving just before its
/// turn ends to start a new one. The other user's card is up within a turn
/// of its presenter's first request, keeps its own turn, and gets its share.
#[test]
fn one_user_cannot_hold_the_slot() {
    for ttl in [MIN_TTL_NS, 6 * SECOND, 14 * SECOND, 16 * SECOND, 30 * SECOND, MAX_TTL_NS] {
        for (restart, stall) in [(false, false), (true, false), (false, true), (true, true)] {
            let until = 600 * SECOND;
            let seen = contest(&[1], ttl, restart, stall, until);
            let (asked, up) = seen.first.unwrap_or_else(|| panic!("ttl {ttl}: the victim's card never went up"));
            assert!(up - asked <= TURN + SECOND, "ttl {ttl} restart {restart} stall {stall}: waited {}", up - asked);
            assert!(seen.shortest >= TURN, "ttl {ttl}: the victim's card was taken down after {}", seen.shortest);
            // Two users who both want the slot all the time: about half each.
            assert!(seen.up_for * 5 >= until * 2, "ttl {ttl} restart {restart} stall {stall}: up for {}", seen.up_for);
        }
    }
}

/// Several users who pass the slot between themselves do not keep it either:
/// each card ahead of the victim's has one turn, and a place in the line
/// held back to the last moment costs at most the time a place is kept.
#[test]
fn users_acting_together_cannot_hold_the_slot() {
    for attackers in [&[1u32, 2][..], &[1, 2, 3]] {
        let ahead = attackers.len() as u64;
        for ttl in [6 * SECOND, 30 * SECOND, MAX_TTL_NS] {
            for (restart, stall) in [(false, false), (true, false), (false, true), (true, true)] {
                let until = 600 * SECOND;
                let seen = contest(attackers, ttl, restart, stall, until);
                let (asked, up) = seen.first.expect("the victim's card went up");
                let bound = ahead * TURN + (ahead - 1) * LINE_KEEP_NS + SECOND;
                assert!(up - asked <= bound, "{attackers:?} ttl {ttl} restart {restart} stall {stall}: waited {}", up - asked);
                assert!(seen.shortest >= TURN);
                // A fair share of the time, less what stalling can cost.
                let share = until / (ahead + 1);
                assert!(seen.up_for * 4 >= share * 3, "{attackers:?} ttl {ttl} {restart} {stall}: up for {}", seen.up_for);
            }
        }
    }
}

/// The worst case the limits allow: four cards wait, and the last one's
/// presenter is the last to ask. It is up within three turns.
#[test]
fn the_last_of_four_cards_is_up_within_three_turns() {
    let mut h = Harness::new();
    let ids: Vec<TicketId> = (1..=MAX_WAITING as u32).map(|uid| ticket(&mut h, uid, 0, TTL).unwrap()).collect();
    assert_eq!(ticket(&mut h, 9, 0, TTL), Err(Refusal::WaitingLimit));
    h.present(ids[0], 0).unwrap();
    let mut now = 0;
    let last = loop {
        now += TICK;
        if round(&mut h, &ids, now) == Some(ids[3]) {
            break now;
        }
        assert!(now < TTL);
    };
    assert_eq!(last, 3 * TURN);
}

// The last of four cards has a whole turn inside the longest life of a ticket.
const _: () = assert!((MAX_WAITING as u64) * TURN <= MAX_TTL_NS);
