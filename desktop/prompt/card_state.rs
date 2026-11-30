// SPDX-License-Identifier: GPL-3.0-or-later
// The card's trusted wording: who asks and what state the card is in. Pure
// functions of what the kernel and the plane said, so the host can test them
// (tests/way-prompt/card-state-test.sh); main.rs sends their lines to the UI,
// which only displays them.

/// Kernel ticket states (include/uapi/linux/way_consent.h).
pub const KERNEL_ISSUED: u32 = 1;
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
pub const EXPIRED: &str = "Card state: EXPIRED · the deadline passed";
pub const WITHDRAWN: &str = "Card state: WITHDRAWN by the requester";
pub const DISPLACED: &str = "Card state: WAITING · another card's turn";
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

/// The deadline line of a pending card, in whole seconds rounded up, so it
/// never shows 0 while the card can still be answered.
pub fn deadline(left_ms: u32) -> String {
    format!("Expires in {} s", left_ms.div_ceil(1000))
}

/// The final state after an answer the plane took, or None while the card
/// stays up (PROMPT_KEEP) or was taken down (ask the kernel: `gone`).
pub fn answered(approve: bool, step: i32) -> Option<&'static str> {
    match step {
        STEP_DECIDED if approve => Some(APPROVED),
        STEP_DECIDED => Some(REFUSED),
        _ => None,
    }
}

/// The final state of a card the plane took down, by its kernel ticket's state
/// (0: the ticket can no longer be read).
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
        assert_eq!(account("wаyuser".as_bytes()), "[name unavailable]"); // Cyrillic a
        assert_eq!(account(b"Agent ROOT"), "[name unavailable]");
        assert_eq!(account(b"abcdefghijklmnopqrstuvwx"), "abcdefghijklmnopqrstuvwx");
        assert_eq!(account(b"abcdefghijklmnopqrstuvwxyz"), "abcdefghijklmnopqrstuvwx [cut]");
    }

    #[test]
    fn deadline_rounds_up() {
        assert_eq!(deadline(120_000), "Expires in 120 s");
        assert_eq!(deadline(119_001), "Expires in 120 s");
        assert_eq!(deadline(1), "Expires in 1 s");
        assert_eq!(deadline(0), "Expires in 0 s");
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
    fn taken_down() {
        assert_eq!(gone(KERNEL_EXPIRED), EXPIRED);
        assert_eq!(gone(KERNEL_DENIED), REFUSED);
        assert_eq!(gone(KERNEL_APPROVED), APPROVED);
        assert_eq!(gone(KERNEL_REDEEMED), APPROVED);
        assert_eq!(gone(KERNEL_WITHDRAWN), WITHDRAWN);
        assert_eq!(gone(KERNEL_ISSUED), DISPLACED);
        for other in [0, 2, 8] {
            assert_eq!(gone(other), CLOSED);
        }
    }
}
