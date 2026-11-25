//! Symbolic execution of straight-line stack code: every stack item is a term over named inputs.
//!
//! Stack manipulation (`OP_DUP`, `OP_SWAP`, `OP_PICK`, the altstack, …) is executed exactly. Every other opcode is
//! an uninterpreted function of its operands: `OP_CAT` on the terms a and b leaves the term `CAT(a, b)`. Two pieces
//! of code that leave the same terms and apply the same opcodes to the same operands compute the same values and
//! fail on the same inputs, whatever the opcodes do, as long as each is a function of its operands and the
//! transaction. That leaves out what depends on where an instruction stands (`OP_DEPTH`, `OP_CODESEPARATOR`) and
//! what does not run straight through (conditionals, `OP_IFDUP`, macros, OP_SUCCESSx), which are refused.
//!
//! Three things are known about the opcodes beyond their stack effect:
//!
//! - the operands of [`COMMUTATIVE`] opcodes are unordered;
//! - `OP_CAT` is associative: `CAT(CAT(a, b), c)` and `CAT(a, CAT(b, c))` are the one term `CAT(a, b, c)`;
//! - `OP_PICK` and `OP_ROLL` with a computed index are functions of the index and the items it can reach, when
//!   the index has an upper bound: `<c> OP_AND`, `<c> OP_MIN`, `<c> OP_MOD`, a comparison or a constant.

use std::collections::{BTreeSet, HashMap};

use crate::check::op_tx_effect;
use crate::opcodes::{Class, Opcode};
use crate::script::{decode, push_data, Token};

pub(crate) type TermId = u32;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Term {
    /// A named input.
    Input(String),
    /// A pushed item.
    Const(Vec<u8>),
    /// Result `out` of `op` applied to `args`.
    App { op: u8, args: Vec<TermId>, out: u8 },
}

/// An opcode applied to operands: what a script does besides moving items.
pub(crate) type Application = (u8, Vec<TermId>);

/// `OP_ADD`, `OP_MUL`, `OP_AND`, `OP_OR`, `OP_XOR`, `OP_EQUAL`, `OP_EQUALVERIFY`, `OP_BOOLAND`, `OP_BOOLOR`,
/// `OP_NUMEQUAL`, `OP_NUMEQUALVERIFY`, `OP_NUMNOTEQUAL`, `OP_MIN`, `OP_MAX`.
pub(crate) const COMMUTATIVE: [u8; 14] =
    [0x93, 0x95, 0x84, 0x85, 0x86, 0x87, 0x88, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0xa3, 0xa4];

pub(crate) const OP_CAT: u8 = 0x7e;

/// Opcodes that leave 0 or 1: `OP_EQUAL`, `OP_NOT`, `OP_0NOTEQUAL`, `OP_BOOLAND`, `OP_BOOLOR`, the numeric
/// comparisons, `OP_WITHIN`, `OP_CHECKSIG`, `OP_CHECKSIGFROMSTACK`.
const BOOLEAN: [u8; 14] = [0x87, 0x91, 0x92, 0x9a, 0x9b, 0x9c, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa5, 0xac, 0xcc];

/// The most items a computed `OP_PICK` or `OP_ROLL` index may reach.
const MAX_WINDOW: u64 = 16;

/// Interned terms: equal terms have equal ids.
#[derive(Clone, Default)]
pub(crate) struct Terms {
    terms: Vec<Term>,
    ids: HashMap<Term, TermId>,
}

impl Terms {
    pub(crate) fn intern(&mut self, term: Term) -> TermId {
        if let Some(&id) = self.ids.get(&term) {
            return id;
        }
        let id = self.terms.len() as TermId;
        self.terms.push(term.clone());
        self.ids.insert(term, id);
        id
    }

    pub(crate) fn get(&self, id: TermId) -> &Term {
        &self.terms[id as usize]
    }

    /// An upper bound of the term as a number, if one is known.
    fn bound(&self, id: TermId) -> Option<u64> {
        let constant = |id: TermId| match self.get(id) {
            Term::Const(data) => le_number(data),
            _ => None,
        };
        match self.get(id) {
            Term::Input(_) => None,
            Term::Const(data) => le_number(data),
            Term::App { op, args, .. } => match op {
                0x84 | 0xa3 => args.iter().filter_map(|&a| constant(a)).min(), // OP_AND, OP_MIN
                0x97 => constant(args[1])?.checked_sub(1),                     // OP_MOD
                op if BOOLEAN.contains(op) => Some(1),
                _ => None,
            },
        }
    }

    /// The term as an expression: `CAT(a, SHA256(b))`. `names` gives the terms that have one.
    pub(crate) fn show(&self, id: TermId, names: &HashMap<TermId, String>) -> String {
        if let Some(name) = names.get(&id) {
            return name.clone();
        }
        match self.get(id) {
            Term::Input(name) => name.clone(),
            // a number without trailing zero bytes reads as the number; long data as its length
            Term::Const(data) => match le_number(data) {
                Some(n) if data.last() != Some(&0) => n.to_string(),
                _ if data.len() > 8 => format!("<{}B>", data.len()),
                _ => format!("0x{}", data.iter().map(|b| format!("{b:02x}")).collect::<String>()),
            },
            Term::App { op, args, out } => {
                let name = Opcode::from_u8(*op).name();
                let args: Vec<String> = args.iter().map(|&a| self.show(a, names)).collect();
                let which = if *out > 0 { format!("#{out}") } else { String::new() };
                format!("{}{which}({})", name.strip_prefix("OP_").unwrap_or(name), args.join(", "))
            }
        }
    }
}

/// The shortest push of `data`, as `gsr schedule` writes hex tokens.
pub(crate) fn push_of(data: &[u8]) -> Vec<u8> {
    let len = data.len();
    let mut out = match len {
        0..=75 => vec![len as u8],
        76..=255 => vec![0x4c, len as u8],
        256..=65535 => vec![0x4d, len as u8, (len >> 8) as u8],
        _ => [&[0x4e][..], &(len as u32).to_le_bytes()].concat(),
    };
    out.extend_from_slice(data);
    out
}

fn le_number(data: &[u8]) -> Option<u64> {
    data.iter().skip(8).all(|&b| b == 0).then(|| data.iter().take(8).rev().fold(0, |n, &b| n << 8 | b as u64))
}

/// The stacks of a script run on terms, and the opcodes it applied.
pub(crate) struct Machine<'a> {
    pub(crate) terms: &'a mut Terms,
    pub(crate) stack: Vec<TermId>,
    pub(crate) alt: Vec<TermId>,
    pub(crate) applied: BTreeSet<Application>,
}

impl<'a> Machine<'a> {
    pub(crate) fn new(terms: &'a mut Terms, stack: Vec<TermId>, alt: Vec<TermId>) -> Self {
        Machine { terms, stack, alt, applied: BTreeSet::new() }
    }

    /// Runs `code`, which must be instructions without macros. Fails at the first instruction that cannot be run
    /// on terms or reaches below the stacks it started with.
    pub(crate) fn run(&mut self, code: &[u8]) -> Result<(), String> {
        let d = decode(code).map_err(|e| e.to_string())?;
        if !d.bodies.is_empty() {
            return Err("macro declarations cannot be run on terms".into());
        }
        for &(t, at) in &d.main {
            let Token::Op(instruction) = t else { unreachable!("no declarations") };
            self.step(instruction).map_err(|e| format!("byte {at}: {e}"))?;
        }
        Ok(())
    }

    fn pop(&mut self, op: Opcode) -> Result<TermId, String> {
        self.stack.pop().ok_or_else(|| format!("{op} reaches below the stack"))
    }

    /// The item `depth` below the top.
    fn peek(&self, op: Opcode, depth: usize) -> Result<TermId, String> {
        let n = self.stack.len();
        if depth >= n {
            return Err(format!("{op} reaches below the stack"));
        }
        Ok(self.stack[n - 1 - depth])
    }

    fn apply(&mut self, op: u8, mut args: Vec<TermId>, results: u8) {
        if COMMUTATIVE.contains(&op) {
            args.sort_unstable();
        }
        if op == OP_CAT {
            // one concatenation of all the parts, however they were grouped
            let parts = |&a: &TermId| match self.terms.get(a) {
                Term::App { op: OP_CAT, args, .. } => args.clone(),
                _ => vec![a],
            };
            args = args.iter().flat_map(parts).collect();
        }
        for out in 0..results {
            let id = self.terms.intern(Term::App { op, args: args.clone(), out });
            self.stack.push(id);
        }
        self.applied.insert((op, args));
    }

    pub(crate) fn step(&mut self, instruction: &[u8]) -> Result<(), String> {
        let op = Opcode::from_u8(instruction[0]);
        let byte = op.to_u8();
        match op.class() {
            Class::PushBytes(_) | Class::PushData(_) => {
                let data = push_data(instruction).expect("push").to_vec();
                let id = self.terms.intern(Term::Const(data));
                self.stack.push(id);
            }
            Class::PushNum(n) => {
                let id = self.terms.intern(Term::Const(vec![n]));
                self.stack.push(id);
            }
            Class::Operation => match byte {
                0x61 => {} // OP_NOP
                0x6b => {
                    let x = self.pop(op)?;
                    self.alt.push(x);
                }
                0x6c => {
                    let x = self.alt.pop().ok_or("OP_FROMALTSTACK reaches below the altstack")?;
                    self.stack.push(x);
                }
                // OP_2DROP, OP_DROP
                0x6d | 0x75 => {
                    for _ in 0..if byte == 0x6d { 2 } else { 1 } {
                        self.pop(op)?;
                    }
                }
                // OP_2DUP, OP_3DUP, OP_DUP: copy the top n
                0x6e | 0x6f | 0x76 => {
                    let n = [(0x6e, 2), (0x6f, 3), (0x76, 1)].iter().find(|c| c.0 == byte).expect("listed").1;
                    for _ in 0..n {
                        let x = self.peek(op, n - 1)?;
                        self.stack.push(x);
                    }
                }
                // OP_2OVER
                0x70 => {
                    for _ in 0..2 {
                        let x = self.peek(op, 3)?;
                        self.stack.push(x);
                    }
                }
                // OP_2ROT, OP_2SWAP: the pair 4 or 2 below the top pair moves to the top
                0x71 | 0x72 => {
                    let depth = if byte == 0x71 { 5 } else { 3 };
                    self.peek(op, depth)?;
                    for _ in 0..2 {
                        let x = self.stack.remove(self.stack.len() - 1 - depth);
                        self.stack.push(x);
                    }
                }
                // OP_NIP
                0x77 => {
                    self.peek(op, 1)?;
                    self.stack.remove(self.stack.len() - 2);
                }
                // OP_OVER
                0x78 => {
                    let x = self.peek(op, 1)?;
                    self.stack.push(x);
                }
                // OP_ROT, OP_SWAP
                0x7b | 0x7c => {
                    let depth = if byte == 0x7b { 2 } else { 1 };
                    self.peek(op, depth)?;
                    let x = self.stack.remove(self.stack.len() - 1 - depth);
                    self.stack.push(x);
                }
                // OP_TUCK
                0x7d => {
                    let x = self.peek(op, 0)?;
                    self.peek(op, 1)?;
                    self.stack.insert(self.stack.len() - 2, x);
                }
                0x79 | 0x7a => self.pick_or_roll(op)?,
                // OP_SIZE keeps its operand
                0x82 => {
                    let x = self.peek(op, 0)?;
                    self.apply(byte, vec![x], 1);
                }
                // OP_CHECKLOCKTIMEVERIFY, OP_CHECKSEQUENCEVERIFY keep theirs and leave nothing
                0xb1 | 0xb2 => {
                    let x = self.pop(op)?;
                    self.apply(byte, vec![x], 0);
                    self.stack.push(x);
                }
                0xbf => {
                    let selector = match self.stack.last().map(|&t| self.terms.get(t)) {
                        Some(Term::Const(data)) => data.clone(),
                        _ => return Err("OP_TX without a selector pushed before it".into()),
                    };
                    let (pop, push) = op_tx_effect(&selector)?;
                    self.operation(op, pop as usize, push as u8)?;
                }
                0x73 | 0x74 | 0xab => {
                    return Err(format!("{op} depends on more than its operands, so it cannot be scheduled"))
                }
                _ => {
                    let e = op.stack_effect().expect("operations have a stack effect");
                    self.operation(op, e.pop as usize, e.push)?;
                }
            },
            _ => return Err(format!("{op} cannot be scheduled")),
        }
        Ok(())
    }

    fn operation(&mut self, op: Opcode, pop: usize, push: u8) -> Result<(), String> {
        if pop > self.stack.len() {
            return Err(format!("{op} reaches below the stack"));
        }
        let args = self.stack.split_off(self.stack.len() - pop);
        self.apply(op.to_u8(), args, push);
        Ok(())
    }

    fn pick_or_roll(&mut self, op: Opcode) -> Result<(), String> {
        let roll = op.to_u8() == 0x7a;
        let index = self.pop(op)?;
        if let Term::Const(data) = self.terms.get(index) {
            let depth = le_number(data).filter(|&d| d < self.stack.len() as u64);
            let depth = depth.ok_or_else(|| format!("{op} reaches below the stack"))? as usize;
            let at = self.stack.len() - 1 - depth;
            let x = if roll { self.stack.remove(at) } else { self.stack[at] };
            self.stack.push(x);
            return Ok(());
        }
        let bound = self.terms.bound(index).filter(|&b| b < MAX_WINDOW);
        let Some(bound) = bound else {
            return Err(format!("{op} with a computed index that has no known bound below {MAX_WINDOW}"));
        };
        let window = bound as usize + 1;
        if window > self.stack.len() {
            return Err(format!("{op} can reach below the stack"));
        }
        // the index and the items it can reach decide the result: OP_ROLL rearranges them, OP_PICK adds one
        let mut args = vec![index];
        if roll {
            args.extend(self.stack.split_off(self.stack.len() - window));
            self.apply(op.to_u8(), args, window as u8);
        } else {
            args.extend_from_slice(&self.stack[self.stack.len() - window..]);
            self.apply(op.to_u8(), args, 1);
        }
        Ok(())
    }
}

/// The bytes of `tokens`, separated by whitespace: opcode names with or without `OP_`, numbers in decimal of any
/// size (their minimal push), data in hex after `0x` and text without spaces in double quotes (the shortest push of its
/// bytes). It reads what `gsr schedule --asm` writes; macros have no text form.
pub fn assemble(tokens: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for t in tokens.split_whitespace() {
        if t.bytes().all(|b| b.is_ascii_digit()) {
            match t.parse::<u64>() {
                Ok(n) => out.extend(crate::script::minimal_push(n)),
                // above 64 bits: the little-endian bytes, each digit added to ten times the number so far
                Err(_) => {
                    let mut bytes: Vec<u8> = Vec::new();
                    for digit in t.bytes().map(|b| (b - b'0') as u32) {
                        let mut carry = digit;
                        for b in bytes.iter_mut() {
                            carry += *b as u32 * 10;
                            *b = carry as u8;
                            carry >>= 8;
                        }
                        bytes.extend((carry > 0).then_some(carry as u8));
                    }
                    out.extend(push_of(&bytes));
                }
            }
        } else if let Some(text) = t.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
            out.extend(push_of(text.as_bytes()));
        } else if let Some(hex) = t.strip_prefix("0x") {
            if hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("{t}: not hex"));
            }
            let data: Vec<u8> =
                (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect();
            out.extend(push_of(&data));
        } else {
            let op = Opcode::from_name(t).or_else(|| Opcode::from_name(&format!("OP_{t}")));
            let op = op.ok_or_else(|| format!("{t}: not an opcode, a number, 0x hex or \"text\""))?;
            if matches!(op.class(), Class::PushData(_)) || matches!(op.class(), Class::PushBytes(n) if n > 0) {
                return Err(format!("{t}: write pushes as a number or as 0x hex"));
            }
            out.push(op.to_u8());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(terms: &mut Terms, names: &str) -> Vec<TermId> {
        names.split_whitespace().map(|n| terms.intern(Term::Input(n.into()))).collect()
    }

    /// The copies and moves, as Bitcoin Core's interpreter documents them.
    #[test]
    fn copies_and_moves() {
        let cases = [
            ("DUP", "a b c d e f f"),
            ("OVER", "a b c d e f e"),
            ("TUCK", "a b c d f e f"),
            ("SWAP", "a b c d f e"),
            ("ROT", "a b c e f d"),
            ("NIP", "a b c d f"),
            ("DROP", "a b c d e"),
            ("2DUP", "a b c d e f e f"),
            ("3DUP", "a b c d e f d e f"),
            ("2OVER", "a b c d e f c d"),
            ("2SWAP", "a b e f c d"),
            ("2ROT", "c d e f a b"),
            ("2DROP", "a b c d"),
            ("3 PICK", "a b c d e f c"),
            ("3 ROLL", "a b d e f c"),
            ("0 PICK 0 ROLL", "a b c d e f f"),
            ("TOALTSTACK TOALTSTACK FROMALTSTACK", "a b c d e"),
        ];
        for (code, expected) in cases {
            let mut terms = Terms::default();
            let (start, expected) = (inputs(&mut terms, "a b c d e f"), inputs(&mut terms, expected));
            let mut m = Machine::new(&mut terms, start, Vec::new());
            m.run(&assemble(code).unwrap()).unwrap();
            assert_eq!(m.stack, expected, "{code}");
            assert!(m.applied.is_empty());
        }
    }

    /// Every opcode the machine runs takes and leaves as many items as the opcode table says, and fails with
    /// fewer.
    #[test]
    fn stack_effects_match_the_table() {
        for byte in 0x61..=0xcf_u8 {
            let op = Opcode::from_u8(byte);
            let Some(e) = op.stack_effect().filter(|_| op.class() == Class::Operation) else { continue };
            let mut terms = Terms::default();
            let (stack, alt) = (inputs(&mut terms, "a b c d e f g h"), inputs(&mut terms, "x y"));
            let mut m = Machine::new(&mut terms, stack.clone(), alt.clone());
            if m.run(&[byte]).is_err() {
                assert!([0x74, 0xab].contains(&byte), "{op}"); // OP_DEPTH, OP_CODESEPARATOR
                continue;
            }
            let kept = stack.len() - e.pop as usize;
            assert_eq!((m.stack.len(), &m.stack[..kept]), (kept + e.push as usize, &stack[..kept]), "{op}");
            assert_eq!(m.alt.len(), alt.len() - e.alt_pop as usize + e.alt_push as usize, "{op}");
            if e.pop > 0 {
                let mut m = Machine::new(&mut terms, stack[..e.pop as usize - 1].to_vec(), alt);
                assert!(m.run(&[byte]).is_err(), "{op}");
            }
        }
    }

    #[test]
    fn computed_indices() {
        let mut terms = Terms::default();
        let start = inputs(&mut terms, "a b c i");
        // 0 or 1 reaches two items: OP_ROLL rearranges them, OP_PICK adds one, and `a` is not involved
        for (code, left) in [("1 AND ROLL", 3), ("2 MOD PICK", 4)] {
            let mut m = Machine::new(&mut terms, start.clone(), Vec::new());
            m.run(&assemble(code).unwrap()).unwrap();
            assert_eq!((m.stack.len(), m.stack[0]), (left, start[0]));
            assert_eq!(m.applied.len(), 2);
        }
        for code in ["ROLL", "1 ADD PICK", "3 AND PICK", "17 MIN ROLL"] {
            let mut m = Machine::new(&mut terms, start.clone(), Vec::new());
            assert!(m.run(&assemble(code).unwrap()).is_err(), "{code}");
        }
    }
}
