// SPDX-License-Identifier: GPL-3.0-or-later

//! Rules the engine's logic files must keep, checked on their text: no
//! floating point, nothing from the kernel or an allocator, no `unsafe`, and
//! none of the calls that panic.

use std::{fs, path::Path};

const FILES: [&str; 3] = ["fixed.rs", "format.rs", "infer.rs"];

/// The source with comments removed, so prose may use any word.
fn code(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

fn words(code: &str) -> Vec<&str> {
    code.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect()
}

#[test]
fn logic_files_keep_the_rules() {
    let dir = Path::new(env!("WAY_ENGINE_SRC"));
    for file in FILES {
        let code = code(&dir.join(file));
        assert!(code.len() > 500, "{file} is suspiciously empty");
        let words = words(&code);
        for banned in [
            "f32", "f64", "unsafe", "kernel", "alloc", "std", "Vec", "Box", "String",
        ] {
            assert!(!words.contains(&banned), "{file} uses `{banned}`");
        }
        for banned in [
            ".unwrap()",
            ".expect(",
            "panic!",
            "unreachable!",
            "todo!",
            "unimplemented!",
            "assert!(",
            "assert_eq!(",
            "debug_assert",
        ] {
            assert!(!code.contains(banned), "{file} uses `{banned}`");
        }
        // A float literal would be a digit, a dot and a digit.
        let bytes = code.as_bytes();
        for at in 1..bytes.len().saturating_sub(1) {
            let float = bytes[at] == b'.'
                && bytes[at - 1].is_ascii_digit()
                && bytes[at + 1].is_ascii_digit();
            assert!(!float, "{file} has a floating-point literal");
        }
        assert!(
            code.contains("#![deny(clippy::arithmetic_side_effects, clippy::indexing_slicing)]"),
            "{file} must refuse unchecked arithmetic and indexing under clippy"
        );
    }
}
