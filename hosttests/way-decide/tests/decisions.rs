// SPDX-License-Identifier: GPL-3.0-or-later
use way_decide_hosttests::{logic::*, queue::*};
fn req() -> Request {
    Request {
        deadline_ns: 1000,
        schema: 1,
        version: 1,
        count: 3,
        approved: 5,
        rule_choice: 0,
        flags: 0,
        state: [[0; 4]; 32],
    }
}
fn answer(
    r: &Request,
    at: u64,
    policy: Authority,
    advice: Result<Option<Proposal>, Reason>,
) -> Decision {
    finish(r, at, policy, P16(1), advice).unwrap()
}
#[test]
fn model_cannot_escape_safe_set() {
    for count in 1..=8 {
        for approved in 1..(1u32 << count) {
            let mut r = req();
            r.count = count;
            r.approved = approved;
            r.rule_choice = approved.trailing_zeros();
            for i in 0..=33 {
                let p = Some(Proposal {
                    index: i,
                    confidence: P16(65535),
                });
                let d = answer(&r, 1, Authority::Advise, Ok(p));
                assert!(d.choice < count && approved & (1 << d.choice) != 0);
                if i >= count || approved & (1 << i) == 0 {
                    assert_eq!(d.reason, Reason::Outside as u32);
                } else {
                    assert_eq!(d.choice, i);
                }
            }
        }
    }
}
#[test]
fn shadow_returns_rule_and_preserves_model_answer() {
    let d = answer(&req(), 1, Authority::Shadow, Ok(proposal(&[1, 2, 9])));
    assert_eq!(
        (d.choice, d.model_choice, d.authority, d.policy, d.reason),
        (0, 2, 0, 2, 7)
    );
}
#[test]
fn abstain_on_tie_and_below_threshold() {
    assert!(proposal(&[9, 9, 1]).is_none());
    assert_eq!(answer(&req(), 1, Authority::Advise, Ok(None)).reason, 5);
    let d = finish(
        &req(),
        1,
        Authority::Advise,
        P16(10),
        Ok(Some(Proposal {
            index: 2,
            confidence: P16(9),
        })),
    )
    .unwrap();
    assert_eq!((d.choice, d.reason), (0, 5));
    assert_eq!(
        finish(
            &req(),
            1,
            Authority::Advise,
            P16(9),
            Ok(Some(Proposal {
                index: 2,
                confidence: P16(9)
            }))
        )
        .unwrap()
        .choice,
        2
    );
}
#[test]
fn every_failure_uses_rule() {
    for reason in [
        Reason::NoModel,
        Reason::Timeout,
        Reason::Busy,
        Reason::Failed,
        Reason::Interrupted,
        Reason::Audit,
    ] {
        let d = answer(&req(), 1, Authority::Advise, Err(reason));
        assert_eq!(
            (d.choice, d.authority, d.model_choice, d.reason),
            (0, 0, NONE, reason as u32)
        );
    }
}
#[test]
fn deadline_at_equality_overrides_success() {
    for at in [1000, 1001, u64::MAX] {
        let d = answer(&req(), at, Authority::Advise, Ok(proposal(&[1, 2, 3])));
        assert_eq!((d.choice, d.reason, d.model_choice), (0, 2, NONE));
    }
}
#[test]
fn malformed_rules_are_not_invented() {
    let mut r = req();
    r.approved = 2;
    assert!(r.validate(1).is_none());
    r = req();
    r.count = 33;
    assert!(r.validate(1).is_none());
    r = req();
    r.count = 0;
    assert!(r.validate(1).is_none());
    r = req();
    r.approved = 0;
    assert!(r.validate(1).is_none());
    r = req();
    r.approved = 8;
    assert!(r.validate(1).is_none());
    r = req();
    r.schema = 5;
    assert!(r.validate(1).is_none());
    r = req();
    r.version = 2;
    assert!(r.validate(1).is_none());
    r = req();
    r.flags = 1;
    assert!(r.validate(1).is_none());
    r = req();
    r.deadline_ns = MAX_FUTURE_NS + 2;
    assert!(r.validate(1).is_none());
    r = req();
    r.schema = 3;
    r.count = 2;
    assert!(r.validate(1).is_none());
}
#[test]
fn margin_handles_extremes_without_overflow() {
    for scores in [
        [i64::MIN, i64::MAX],
        [i64::MAX, i64::MAX - 1],
        [i64::MIN + 1, i64::MIN],
        [0, -1],
    ] {
        let p = proposal(&scores).unwrap();
        assert_eq!(scores[p.index as usize], *scores.iter().max().unwrap());
    }
    assert_eq!(proposal(&[i64::MIN, i64::MAX]).unwrap().confidence.0, 65535);
    assert_eq!(proposal(&[42]).unwrap().confidence.0, 65535);
    assert!(proposal(&[]).is_none());
    assert!(proposal(&[0; 33]).is_none());
}
#[test]
fn queue_is_bounded_per_caller_and_global_and_fifo() {
    let mut q = Queue::new();
    let mut ids = Vec::new();
    for caller in 0..8 {
        let c = Caller {
            id: caller,
            uid: 0,
            flags: 1,
        };
        for _ in 0..4 {
            ids.push(q.enter(c).unwrap());
        }
        assert!(q.enter(c).is_none());
    }
    assert!(q
        .enter(Caller {
            id: 99,
            uid: 0,
            flags: 1
        })
        .is_none());
    for (i, id) in ids.iter().copied().enumerate() {
        assert!(q.ready(id));
        for other in &ids[i + 1..] {
            assert!(!q.ready(*other));
        }
        q.leave(id);
        q.leave(id);
        assert!(!q.ready(id));
    }
    assert!(q
        .enter(Caller {
            id: 99,
            uid: 0,
            flags: 1
        })
        .is_some());
}
#[test]
fn cancelling_waiters_keeps_head_and_reuses_capacity() {
    let c = Caller {
        id: 1,
        uid: 2,
        flags: 1,
    };
    let mut q = Queue::new();
    let a = q.enter(c).unwrap();
    let b = q.enter(c).unwrap();
    let c2 = q.enter(c).unwrap();
    q.leave(b);
    let d = q.enter(c).unwrap();
    assert!(d > c2);
    assert!(q.ready(a));
    q.leave(a);
    assert!(q.ready(c2));
    q.leave(c2);
    assert!(q.ready(d));
}

#[test]
fn highest_mask_bit_and_unbounded_model_index_are_checked() {
    let mut r = req();
    r.count = 32;
    r.approved = 1u32 << 31;
    r.rule_choice = 31;
    for index in [0, 30, 31, 32, u32::MAX] {
        let d = answer(&r, 1, Authority::Advise,
            Ok(Some(Proposal { index, confidence: P16(65535) })));
        assert_eq!(d.choice, 31);
        assert_eq!(d.reason, if index == 31 { Reason::Model } else { Reason::Outside } as u32);
    }
}
