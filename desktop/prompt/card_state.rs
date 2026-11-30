// SPDX-License-Identifier: GPL-3.0-or-later
// The card's trusted wording: who asks and what state the card is in. Pure
// functions of what the kernel and the plane said, so the host can test them
// (tests/way-prompt/card-state-test.sh); main.rs sends their lines to the UI,
// which only displays them.

/// Kernel ticket states (include/uapi/linux/way_consent.h).
pub const KERNEL_ISSUED: u32 = 1;
pub const KERNEL_SHOWN: u32 = 2;
pub const KERNEL_APPROVED: u32 = 3;
pub const KERNEL_DENIED: u32 = 4;
pub const KERNEL_EXPIRED: u32 = 5;
pub const KERNEL_WITHDRAWN: u32 = 6;
pub const KERNEL_REDEEMED: u32 = 7;

/// The prompt rules' step of a recorded decision (PROMPT_DECIDED,
/// services/consent/prompt_rules.h).
pub const STEP_DECIDED: i32 = 1;

pub const PENDING: &str = "Card state: PENDING";
pub const APPROVED: &str = "Card state: APPROVED";
pub const REFUSED: &str = "Card state: REFUSED";
pub const EXPIRED: &str = "Card state: EXPIRED - the deadline passed";
pub const WITHDRAWN: &str = "Card state: WITHDRAWN by the requester";
pub const DISPLACED: &str = "Card state: WAITING - another card's turn";
pub const CLOSED: &str = "Card state: CLOSED without approval";

/// Account names longer than this are cut on the card.
const NAME_SHOWN: usize = 24;

/// The account name shown beside the kernel's UID. It comes from the account
/// database, never from the requester. Only ASCII letters, digits, dot,
/// underscore and hyphen are shown, so no direction control or look-alike
/// character can reach the card; the UID stays exact either way.
pub fn account(raw: &[u8]) -> String {
    let shown = &raw[..raw.len().min(NAME_SHOWN)];
    if shown.is_empty() || !shown.iter().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(c)) {
        return "[name unavailable]".into();
    }
    let name = String::from_utf8_lossy(shown).into_owned();
    if raw.len() > NAME_SHOWN { name + " [cut]" } else { name }
}

/// The two identity lines: the kernel's principal and the user it acts for.
pub fn identity(principal: u64, acts_for: u32, raw_account: &[u8]) -> [String; 2] {
    [format!("Requesting agent: Way principal #{principal}"),
     format!("Acts for user: {} (UID {acts_for})", account(raw_account))]
}

/// The deadline line of a pending card, in whole seconds rounded up.
pub fn deadline(left_ms: u32) -> String {
    format!("Expires in {} s", left_ms.div_ceil(1000))
}

/// What one look at the card's two sources means.
#[derive(Debug, PartialEq, Eq)]
pub enum Tick {
    /// Both the kernel and the plane hold the card open; the nearer deadline.
    Pending(u32),
    /// The card has ended, in this state.
    Final(&'static str),
}

/// plane: the plane's remaining time while it still offers this card, else None.
/// kernel: the ticket's state and remaining time from WAY_CONSENT_IOC_READ, or
/// None when the read failed. PENDING only while the ticket is SHOWN with time
/// left and the plane still offers it with time left; a final kernel state ends
/// the card in that state whatever the plane says; a failed read closes it.
pub fn tick(plane: Option<u32>, kernel: Option<(u32, u32)>) -> Tick {
    match (kernel, plane) {
        (None, _) => Tick::Final(CLOSED),
        (Some((KERNEL_SHOWN, 0)), _) => Tick::Final(EXPIRED),
        (Some((KERNEL_SHOWN, kernel_left)), Some(plane_left)) if plane_left > 0 =>
            Tick::Pending(kernel_left.min(plane_left)),
        (Some((state, _)), _) => Tick::Final(gone(state)),
    }
}

/// The final state after an answer the plane took, or None while the card
/// stays up (PROMPT_KEEP) or was taken down (then ask `tick`).
pub fn answered(approve: bool, step: i32) -> Option<&'static str> {
    match step {
        STEP_DECIDED if approve => Some(APPROVED),
        STEP_DECIDED => Some(REFUSED),
        _ => None,
    }
}

/// The final state of a ticket the card no longer shows, by its kernel state
/// (a ticket still SHOWN, or of an unknown state, closed without approval).
pub fn gone(kernel_state: u32) -> &'static str {
    match kernel_state {
        KERNEL_APPROVED | KERNEL_REDEEMED => APPROVED,
        KERNEL_DENIED => REFUSED,
        KERNEL_EXPIRED => EXPIRED,
        KERNEL_WITHDRAWN => WITHDRAWN,
        KERNEL_ISSUED => DISPLACED,
        _ => CLOSED,
    }
}

/// Why the presenter gave up on a card it was showing. The plane then records
/// a denial; the card never becomes an approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The trusted session, its active seat or the frozen desktop was lost.
    Session,
    /// The card did not paint in time.
    Paint,
    /// The card's screen stopped answering or closed its connection.
    Screen,
    /// The card's screen sent oversized or malformed input.
    Input,
    /// The presenter was asked to end (SIGTERM, SIGHUP or SIGINT).
    Terminated,
}

/// The final line of a card the presenter gave up on.
pub fn failed(kind: Failure) -> &'static str {
    match kind {
        Failure::Session => "Card state: CLOSED without approval (session lost)",
        Failure::Paint => "Card state: CLOSED without approval (no paint)",
        Failure::Screen => "Card state: CLOSED without approval (screen lost)",
        Failure::Input => "Card state: CLOSED without approval (bad input)",
        Failure::Terminated => "Card state: CLOSED without approval (terminated)",
    }
}

/// The one final line of every card the presenter showed, however it ended.
pub fn finish(end: Result<&'static str, Failure>) -> &'static str {
    match end {
        Ok(PENDING) => CLOSED,
        Ok(line) => line,
        Err(kind) => failed(kind),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_lines() {
        assert_eq!(identity(42, 1000, b"wayuser"),
                   ["Requesting agent: Way principal #42".to_string(),
                    "Acts for user: wayuser (UID 1000)".to_string()]);
    }

    #[test]
    fn account_names() {
        assert_eq!(account(b"way.user_1-x"), "way.user_1-x");
        assert_eq!(account(b""), "[name unavailable]");
        assert_eq!(account("w\u{202e}resu".as_bytes()), "[name unavailable]");
        assert_eq!(account("w\u{0430}yuser".as_bytes()), "[name unavailable]"); // Cyrillic a
        assert_eq!(account(b"Agent ROOT"), "[name unavailable]");
        assert_eq!(account(b"abcdefghijklmnopqrstuvwx"), "abcdefghijklmnopqrstuvwx");
        assert_eq!(account(b"abcdefghijklmnopqrstuvwxyz"), "abcdefghijklmnopqrstuvwx [cut]");
    }

    #[test]
    fn deadline_rounds_up() {
        assert_eq!(deadline(120_000), "Expires in 120 s");
        assert_eq!(deadline(119_001), "Expires in 120 s");
        assert_eq!(deadline(1), "Expires in 1 s");
    }

    #[test]
    fn pending_needs_both_sources() {
        assert_eq!(tick(Some(90_000), Some((KERNEL_SHOWN, 80_000))), Tick::Pending(80_000));
        assert_eq!(tick(Some(70_000), Some((KERNEL_SHOWN, 80_000))), Tick::Pending(70_000));
        // The kernel's ticket expired while the plane still offers the card.
        assert_eq!(tick(Some(90_000), Some((KERNEL_EXPIRED, 0))), Tick::Final(EXPIRED));
        assert_eq!(tick(Some(90_000), Some((KERNEL_SHOWN, 0))), Tick::Final(EXPIRED));
        // A ticket that cannot be read is never shown as pending.
        assert_eq!(tick(Some(90_000), None), Tick::Final(CLOSED));
        assert_eq!(tick(None, None), Tick::Final(CLOSED));
        // Every other kernel state ends the card in its own state, whatever the plane says.
        for (state, line) in [(KERNEL_APPROVED, APPROVED), (KERNEL_DENIED, REFUSED),
                              (KERNEL_EXPIRED, EXPIRED), (KERNEL_WITHDRAWN, WITHDRAWN),
                              (KERNEL_REDEEMED, APPROVED), (KERNEL_ISSUED, DISPLACED)] {
            assert_eq!(tick(Some(90_000), Some((state, 5_000))), Tick::Final(line));
            assert_eq!(tick(None, Some((state, 5_000))), Tick::Final(line));
        }
        // The plane took the card down while the kernel still shows it.
        assert_eq!(tick(None, Some((KERNEL_SHOWN, 5_000))), Tick::Final(CLOSED));
        assert_eq!(tick(Some(0), Some((KERNEL_SHOWN, 5_000))), Tick::Final(CLOSED));
        // Nothing but a pending pair yields PENDING.
        for kernel in [None, Some((0, 0)), Some((KERNEL_SHOWN, 0)), Some((KERNEL_EXPIRED, 9)), Some((99, 9))] {
            for plane in [None, Some(0), Some(9)] {
                assert!(!matches!(tick(plane, kernel), Tick::Pending(_)), "{plane:?} {kernel:?}");
            }
        }
    }

    #[test]
    fn answers() {
        assert_eq!(answered(true, STEP_DECIDED), Some(APPROVED));
        assert_eq!(answered(false, STEP_DECIDED), Some(REFUSED));
        assert_eq!(answered(true, 0), None);
        assert_eq!(answered(false, 0), None);
        assert_eq!(answered(true, 2), None);
    }

    #[test]
    fn every_exit_has_a_final_state() {
        for kind in [Failure::Session, Failure::Paint, Failure::Screen, Failure::Input, Failure::Terminated] {
            let line = finish(Err(kind));
            assert!(line.starts_with(CLOSED) && line != PENDING, "{line}");
        }
        assert_eq!(finish(Ok(APPROVED)), APPROVED);
        assert_eq!(finish(Ok(EXPIRED)), EXPIRED);
        assert_eq!(finish(Ok(PENDING)), CLOSED);
    }

    #[test]
    fn lines_are_ascii() {
        let mut lines = vec![PENDING, APPROVED, REFUSED, EXPIRED, WITHDRAWN, DISPLACED, CLOSED];
        lines.extend([Failure::Session, Failure::Paint, Failure::Screen, Failure::Input, Failure::Terminated].map(failed));
        for line in lines {
            assert!(line.is_ascii(), "{line}");
        }
        assert!(deadline(5_000).is_ascii() && identity(1, 2, b"x")[1].is_ascii());
    }
}
