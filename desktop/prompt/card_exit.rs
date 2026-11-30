// SPDX-License-Identifier: GPL-3.0-or-later
// How a card ends on the wire, and the presenter's own termination: every card the presenter
// opens ends in exactly one final state frame (card_state::finish), whatever ended it. Free of
// the C seam, so the host tests it (tests/way-prompt/card-state-test.sh).
use std::io::{self, Write};
use std::sync::atomic::{AtomicI32, Ordering};

use crate::card_state::{self, Failure};

pub const SIGHUP: i32 = 1;
pub const SIGINT: i32 = 2;
pub const SIGTERM: i32 = 15;

/// Lowercase hex of the bytes before the first NUL; "-" for none.
pub fn hex(bytes: &[u8]) -> String {
    let s: String = bytes.iter().take_while(|b| **b != 0).map(|b| format!("{b:02x}")).collect();
    if s.is_empty() { "-".into() } else { s }
}

/// One state frame: the state line and the deadline line; `last` marks the final one.
pub fn state<W: Write>(out: &mut W, task: u32, corr: u32, line: &str, deadline: &str, last: bool) -> io::Result<()> {
    writeln!(out, "STATE {task} {corr} {} {} {}", u8::from(last), hex(line.as_bytes()), hex(deadline.as_bytes()))
}

/// A presenter failure: its class for the card, and the error for the journal.
pub type Failed = (Failure, io::Error);

/// How one card ended.
pub struct Ended {
    /// The final state line, as sent (or as it would have been).
    pub line: &'static str,
    /// Whether the final frame and CLOSED reached the card's screen.
    pub sent: io::Result<()>,
    /// Ok when the card ended by its answer or its tickets; Err when the presenter gave up,
    /// and the caller then denies through the plane.
    pub result: io::Result<()>,
}

/// Run one card: `setup` is the connection's preparation (non-blocking mode); `show` runs the
/// card only when it succeeded. Every way out, a failed setup included, sends one final state
/// frame and CLOSED; a write failure of that frame is reported, never turned into success.
pub fn run<W: Write>(out: &mut W, task: u32, corr: u32, setup: io::Result<()>,
                     show: impl FnOnce(&mut W) -> Result<&'static str, Failed>) -> Ended {
    let end = match setup {
        Ok(()) => show(out),
        Err(error) => Err((Failure::Screen, error)),
    };
    let line = card_state::finish(end.as_ref().map(|line| *line).map_err(|(kind, _)| *kind));
    let sent = state(out, task, corr, line, "", true).and_then(|()| writeln!(out, "CLOSED {task} {corr}"));
    Ended { line, sent, result: end.map(|_| ()).map_err(|(_, error)| error) }
}

static SIGNAL: AtomicI32 = AtomicI32::new(0);

unsafe extern "C" {
    fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
}

extern "C" fn on_signal(signum: i32) {
    // Only an atomic store: async-signal-safe.
    SIGNAL.store(signum, Ordering::SeqCst);
}

/// Take SIGTERM, SIGHUP and SIGINT as a request to end: the card loop then closes its card as
/// "terminated" and the presenter denies through the plane before it exits. SIGKILL cannot be
/// caught; the kernel ticket stays authoritative and is never approved by an absent presenter.
pub fn catch_termination() {
    for signum in [SIGHUP, SIGINT, SIGTERM] {
        unsafe { signal(signum, on_signal) };
    }
}

/// The signal that asked the presenter to end, if one did.
pub fn terminated() -> Option<i32> {
    match SIGNAL.load(Ordering::SeqCst) {
        0 => None,
        signum => Some(signum),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> { Err(io::Error::other("screen gone")) }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }

    fn frames(out: &[u8]) -> String { String::from_utf8(out.to_vec()).unwrap() }

    #[test]
    fn a_failed_setup_still_ends_in_a_final_state() {
        let mut out = Vec::new();
        let ended = run(&mut out, 7, 9, Err(io::Error::other("set_nonblocking")),
                        |_| panic!("the card must not run after a failed setup"));
        assert_eq!(ended.line, card_state::failed(Failure::Screen));
        assert!(ended.sent.is_ok() && ended.result.is_err());
        assert_eq!(frames(&out), format!("STATE 7 9 1 {} -\nCLOSED 7 9\n", hex(ended.line.as_bytes())));
    }

    #[test]
    fn a_final_frame_write_failure_is_reported_and_stays_a_denial() {
        let ended = run(&mut Broken, 7, 9, Ok(()),
                        |_| Err((Failure::Session, io::Error::other("lost"))));
        assert!(ended.sent.is_err() && ended.result.is_err());
        assert_eq!(ended.line, card_state::failed(Failure::Session));
        // An answer the plane already took stays that answer; the failed frame is reported.
        let ended = run(&mut Broken, 7, 9, Ok(()), |_| Ok(card_state::APPROVED));
        assert!(ended.sent.is_err() && ended.result.is_ok());
    }

    #[test]
    fn pending_is_never_a_final_frame() {
        let mut out = Vec::new();
        let ended = run(&mut out, 1, 2, Ok(()), |_| Ok(card_state::PENDING));
        assert_eq!(ended.line, card_state::CLOSED);
        assert!(!frames(&out).contains(&hex(card_state::PENDING.as_bytes())));
    }

    #[test]
    fn sigterm_closes_the_card_as_terminated() {
        unsafe extern "C" {
            fn raise(signum: i32) -> i32;
        }
        catch_termination();
        assert_eq!(unsafe { raise(SIGTERM) }, 0);
        assert_eq!(terminated(), Some(SIGTERM));
        let mut out = Vec::new();
        let ended = run(&mut out, 3, 4, Ok(()), |_| match terminated() {
            Some(signum) => Err((Failure::Terminated, io::Error::other(format!("signal {signum}")))),
            None => Ok(card_state::APPROVED),
        });
        assert_eq!(ended.line, "Card state: CLOSED without approval (terminated)");
        assert!(ended.result.is_err());
        assert!(frames(&out).ends_with("CLOSED 3 4\n"));
    }
}
