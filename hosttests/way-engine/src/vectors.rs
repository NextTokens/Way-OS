// SPDX-License-Identifier: GPL-3.0-or-later

//! Golden vector files: inputs for a model and the outputs it must give.
//!
//! The format is text, so a change shows up in a diff and the guest's C test
//! program can read it with `fscanf`:
//!
//! ```text
//! wayv 1 <in_dim> <out_dim> <cases>
//! case <rows> <best_index> <best_value>
//! i <in_dim integers>          one line per row
//! o <out_dim integers>         one line per row
//! ```
//!
//! `best_index` is the position of the largest output in row-major order and
//! `best_value` is that output; the first of equal outputs wins.

use crate::builder::ModelSpec;
use crate::infer::Best;
use crate::reference;
use std::fmt::Write as _;

/// One call of the engine and its expected result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    pub rows: usize,
    pub inputs: Vec<i32>,
    pub outputs: Vec<i64>,
    pub best: Best,
}

/// The cases of one model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vectors {
    pub in_dim: usize,
    pub out_dim: usize,
    pub cases: Vec<Case>,
}

impl Vectors {
    /// Computes the expected outputs of `inputs` with the exact reference.
    pub fn golden(spec: &ModelSpec, inputs: &[Vec<i32>]) -> Vectors {
        let cases = inputs
            .iter()
            .map(|rows| {
                let (outputs, best) = reference::exact_rows(spec, rows);
                Case {
                    rows: rows.len() / spec.in_dim(),
                    inputs: rows.clone(),
                    outputs,
                    best,
                }
            })
            .collect();
        Vectors {
            in_dim: spec.in_dim(),
            out_dim: spec.out_dim(),
            cases,
        }
    }

    pub fn to_text(&self) -> String {
        let mut text = String::new();
        writeln!(
            text,
            "wayv 1 {} {} {}",
            self.in_dim,
            self.out_dim,
            self.cases.len()
        )
        .unwrap();
        for case in &self.cases {
            writeln!(
                text,
                "case {} {} {}",
                case.rows, case.best.index, case.best.value
            )
            .unwrap();
            for row in case.inputs.chunks(self.in_dim) {
                text.push('i');
                for value in row {
                    write!(text, " {value}").unwrap();
                }
                text.push('\n');
            }
            for row in case.outputs.chunks(self.out_dim) {
                text.push('o');
                for value in row {
                    write!(text, " {value}").unwrap();
                }
                text.push('\n');
            }
        }
        text
    }

    pub fn from_text(text: &str) -> Result<Vectors, String> {
        let mut words = text.split_ascii_whitespace();
        let mut word = |what: &str| words.next().ok_or_else(|| format!("missing {what}"));
        fn number<T: std::str::FromStr>(word: &str, what: &str) -> Result<T, String> {
            word.parse().map_err(|_| format!("bad {what}: {word}"))
        }
        if word("magic")? != "wayv" || word("version")? != "1" {
            return Err("not a version 1 vector file".into());
        }
        let in_dim: usize = number(word("in_dim")?, "in_dim")?;
        let out_dim: usize = number(word("out_dim")?, "out_dim")?;
        let count: usize = number(word("cases")?, "cases")?;
        let mut cases = Vec::with_capacity(count);
        for _ in 0..count {
            if word("case")? != "case" {
                return Err("expected a case".into());
            }
            let rows: usize = number(word("rows")?, "rows")?;
            let index: u32 = number(word("best_index")?, "best_index")?;
            let value: i64 = number(word("best_value")?, "best_value")?;
            let mut inputs = Vec::with_capacity(rows * in_dim);
            for _ in 0..rows {
                if word("i")? != "i" {
                    return Err("expected an input row".into());
                }
                for _ in 0..in_dim {
                    inputs.push(number(word("input")?, "input")?);
                }
            }
            let mut outputs = Vec::with_capacity(rows * out_dim);
            for _ in 0..rows {
                if word("o")? != "o" {
                    return Err("expected an output row".into());
                }
                for _ in 0..out_dim {
                    outputs.push(number(word("output")?, "output")?);
                }
            }
            cases.push(Case {
                rows,
                inputs,
                outputs,
                best: Best { index, value },
            });
        }
        if words.next().is_some() {
            return Err("text after the last case".into());
        }
        Ok(Vectors {
            in_dim,
            out_dim,
            cases,
        })
    }
}
