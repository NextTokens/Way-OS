// SPDX-License-Identifier: GPL-3.0-or-later

//! Rules the consent logic files must keep, checked on their text: nothing
//! from the kernel or an allocator, no `unsafe`, no floating point, and none
//! of the calls that panic. Each file's own tests, after its `#[cfg(test)]`
//! line, are not part of what the kernel compiles and are left out.

use std::{fs, path::Path};

const FILES: [&str; 7] = ["limits.rs", "token.rs", "witness.rs", "rate.rs", "request.rs", "audit.rs", "table.rs"];

/// The source the kernel compiles, with comments removed, so prose may use
/// any word.
fn code(path: &Path) -> String {
    let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let product = text.split("#[cfg(test)]").next().unwrap_or("");
    product.lines().map(|line| line.split("//").next().unwrap_or("")).collect::<Vec<_>>().join("\n")
}

fn words(code: &str) -> Vec<&str> {
    code.split(|c: char| !(c.is_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).collect()
}

#[test]
fn logic_files_keep_the_rules() {
    let dir = Path::new(env!("WAY_CONSENT_SRC"));
    for file in FILES {
        let text = fs::read_to_string(dir.join(file)).unwrap();
        assert!(text.starts_with("// SPDX-License-Identifier: GPL-2.0-only\n"), "{file}: licence line");
        assert!(text.contains("Origin:"), "{file} does not say where it came from");
        assert!(text.contains("#![forbid(unsafe_code)]"), "{file} does not forbid unsafe code");

        let code = code(&dir.join(file));
        assert!(code.len() > 200, "{file} is suspiciously empty");
        let words = words(&code);
        for banned in ["f32", "f64", "unsafe", "kernel", "bindings", "alloc", "std", "Vec", "Box", "String"] {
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
            let float = bytes[at] == b'.' && bytes[at - 1].is_ascii_digit() && bytes[at + 1].is_ascii_digit();
            assert!(!float, "{file} has a floating-point literal");
        }
        // The files find each other through `super`, so that they compile
        // the same as children of the kernel module and of this crate.
        assert!(!code.contains("crate::"), "{file} names its crate");
    }
}
