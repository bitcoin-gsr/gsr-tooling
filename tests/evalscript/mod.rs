//! Bitcoin Core's interpreter of Tapleaf 0xC2, through `bitcoin-util evalscript` of the gsr branch
//! (jmoik/bitcoin, commit `39fa77d31f` on). `GSR_BITCOIN_UTIL` is the path of the binary.
//!
//! The command runs one script on one stack, without a transaction: `OP_TX` and the locktime opcodes fail, and
//! every signature that is not empty is invalid.
#![allow(dead_code)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const NOT_ONE_ITEM: &str = "Stack size must be exactly one after execution";

pub struct Core(PathBuf);

/// What the interpreter says of one script on one stack.
#[derive(Debug, PartialEq, Eq)]
pub struct Verdict {
    pub success: bool,
    pub error: Option<String>,
    /// The stack where it stopped. After a success it is empty: the one item is taken.
    pub stack: Vec<Vec<u8>>,
    /// The varops it charged. Where an opcode failed, the interpreter reports none.
    pub varops: u64,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

impl Core {
    /// The interpreter at `GSR_BITCOIN_UTIL`.
    pub fn new() -> Core {
        let path = std::env::var("GSR_BITCOIN_UTIL").expect("set GSR_BITCOIN_UTIL to the path of bitcoin-util");
        Core(PathBuf::from(path))
    }

    /// Runs `script` as a leaf on `stack`, the first item at the bottom.
    pub fn eval(&self, script: &[u8], stack: &[Vec<u8>]) -> Verdict {
        let items: Vec<String> = stack.iter().map(|item| format!("\"{}\"", hex(item))).collect();
        let request = format!(
            "{{\"protocol\":1,\"sigversion\":\"tapleaf_0xc2\",\"script\":\"{}\",\"stack\":[{}],\"varops_budget\":{}}}",
            hex(script),
            items.join(","),
            u32::MAX
        );
        let mut child = Command::new(&self.0)
            .arg("evalscript")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{}: {e}", self.0.display()));
        child.stdin.take().unwrap().write_all(request.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success(), "evalscript: {}", String::from_utf8_lossy(&out.stderr));
        // the fields of the one object it prints
        let after = |key: &str| text.split_once(key).unwrap_or_else(|| panic!("no {key} in {text}")).1;
        let error = after("\"error\":");
        let error = error.strip_prefix('"').map(|rest| rest.split_once('"').unwrap().0.to_string());
        let stack = after("\"stack-after\":[").split_once(']').unwrap().0;
        let stack = stack.split(',').filter(|item| !item.is_empty()).map(|item| unhex(item.trim_matches('"')));
        let left = after("\"varops-budget-remaining\":").trim_end_matches(['}', '\n']).parse::<u64>().unwrap();
        let varops = u32::MAX as u64 - left;
        Verdict { success: after("\"success\":").starts_with("true"), error, stack: stack.collect(), varops }
    }

    /// The varops `script` runs with on `stack`, if it runs to its end. The two items that [`Core::run`] adds
    /// are there as well, so that a script may leave any stack; they cost the same for every script.
    pub fn varops(&self, script: &[u8], stack: &[Vec<u8>]) -> Option<u64> {
        let verdict = self.eval(&[script, &[0x51, 0x51]].concat(), stack);
        (verdict.error.as_deref() == Some(NOT_ONE_ITEM)).then_some(verdict.varops)
    }

    /// Every item `script` leaves on `stack`, or the error it fails with. Two more items are left on top for
    /// that, so that the interpreter stops at the end with the whole stack and not at its rule for one item.
    pub fn run(&self, script: &[u8], stack: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, String> {
        let verdict = self.eval(&[script, &[0x51, 0x51]].concat(), stack);
        match verdict.error.as_deref() {
            Some(NOT_ONE_ITEM) => {
                let mut left = verdict.stack;
                assert!(left.len() >= 2 && left.split_off(left.len() - 2) == [[1], [1]], "the two items are gone");
                Ok(left)
            }
            Some(error) => Err(error.to_string()),
            None => panic!("a stack of two items and more passed"),
        }
    }
}

/// `f` of every item, on all cores: a run of the interpreter is a process of its own.
pub fn each<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let size = items.len().div_ceil(threads).max(1);
    std::thread::scope(|s| {
        let handles: Vec<_> =
            items.chunks(size).map(|chunk| s.spawn(|| chunk.iter().map(&f).collect::<Vec<_>>())).collect();
        handles.into_iter().flat_map(|h| h.join().expect("a thread panicked")).collect()
    })
}

/// Random numbers that are the same in every run.
pub struct Random(u64);

impl Random {
    pub fn new(seed: u64) -> Random {
        Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    /// A number below `n`.
    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 33) as usize % n
    }

    /// A short item: often empty, 1 or another small number, sometimes with zero bytes at its end.
    pub fn item(&mut self) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..self.below(5)).map(|_| self.below(256) as u8).collect();
        match self.below(6) {
            0 => bytes.push(0),
            1 => bytes = vec![self.below(20) as u8],
            2 => bytes = vec![self.below(3) as u8; self.below(3)],
            _ => {}
        }
        bytes
    }
}
