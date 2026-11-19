// SPDX-License-Identifier: GPL-3.0-or-later
include!(concat!(env!("OUT_DIR"), "/logic.rs"));

#[cfg(test)]
mod tests {
    use super::logic::*;
    #[test] fn pins_are_counted() {
        let mut s = State::new(0);
        assert_eq!(s.pin(1), 0);
        assert_eq!(s.unpin(2), 0);
        assert!(!s.purge(100, 5));
        assert_eq!(s.unpin(3), 0);
        assert!(s.purge(100, 5));
    }
    #[test] fn recent_equality_and_future_are_protected() {
        let mut s = State::new(10);
        s.unpin(20);
        for now in [0, 19, 20, 24] { assert!(!s.eligible(now, 5)); }
        assert!(s.eligible(25, 5));
    }
    #[test] fn lost_contents_are_reported_exactly_once() {
        let mut s = State::new(0);
        s.unpin(0);
        assert!(s.purge(5, 5));
        assert!(!s.purge(6, 5));
        assert_eq!(s.pin(7), 1);
        assert_eq!(s.pin(8), 0);
    }
    #[test] fn invalid_unpin_and_pin_overflow_preserve_state() {
        let mut s = State { touched: 0, pins: 0, state: PURGED };
        let old = s;
        assert_eq!(s.unpin(5), -22);
        assert_eq!(s, old);
        s.pins = u32::MAX;
        let old = s;
        assert_eq!(s.pin(5), -75);
        assert_eq!(s, old);
    }
    #[test] fn oldest_first_with_stable_ties() {
        let mut objects = [(20, 1), (10, 5), (10, 3), (30, 2)];
        objects.sort_by(|a, b| if older(a.0, a.1, b.0, b.1) {
            std::cmp::Ordering::Less
        } else if a == b { std::cmp::Ordering::Equal } else { std::cmp::Ordering::Greater });
        assert_eq!(objects, [(10, 3), (10, 5), (20, 1), (30, 2)]);
    }
    #[test] fn missing_prerequisites_fail_closed() {
        assert_eq!(verified(true, 1, 32, 100, 0, 4096), 0);
        for (sealed, alg, digest, sig, ret, len) in [
            (false, 1, 32, 100, 0, 4096), (true, 0, 0, 100, 0, 4096),
            (true, 2, 32, 100, 0, 4096), (true, 1, 64, 100, 0, 4096),
            (true, 1, 32, 0, 0, 4096), (true, 1, 32, 100, -129, 4096),
            (true, 1, 32, 100, 0, 0), (true, 1, 32, 100, 0, MAX_BYTES + 1),
        ] { assert_ne!(verified(sealed, alg, digest, sig, ret, len), 0); }
    }
    #[test] fn repeated_lifecycles_preserve_invariants() {
        for mask in 0u32..4096 {
            let mut s = State::new(0);
            for time in 0..12 {
                if mask & (1 << time) == 0 { s.pin(time); } else { s.unpin(time); }
                s.purge(time, 0);
                assert_eq!(s.state == IN_USE, s.pins != 0);
                assert!(!(s.state == PURGED && s.pins != 0));
            }
        }
    }
}
