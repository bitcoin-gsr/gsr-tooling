//! Symbolic execution of stack code: every stack item is a term over named inputs.
//!
//! Stack manipulation (`OP_DUP`, `OP_SWAP`, `OP_PICK`, the altstack, …) is executed exactly. Every other opcode is
//! an uninterpreted function of its operands: `OP_CAT` on the terms a and b leaves the term `CAT(a, b)`. Two pieces
//! of code that leave the same terms and apply the same opcodes to the same operands compute the same values and
//! fail on the same inputs, whatever the opcodes do, as long as each is a function of its operands and the
//! transaction. That leaves out what depends on where an instruction stands (`OP_DEPTH`, `OP_CODESEPARATOR`) and
//! `OP_IFDUP`, macros and OP_SUCCESSx, which are refused.
//!
//! A branch is run on both sides ([`Machine::run_script`]). Both must leave stacks of one size; where they leave
//! different terms t and e, the item after `OP_ENDIF` is the term "t if c, else e". An opcode applied inside a
//! branch is applied under its conditions ([`Guard`]), and `OP_IF` itself counts as applied to its condition,
//! which it rejects unless it is empty or 1.
//!
//! Three things are known about the opcodes beyond their stack effect:
//!
//! - the operands of [`COMMUTATIVE`] opcodes are unordered;
//! - `OP_CAT` is associative: `CAT(CAT(a, b), c)` and `CAT(a, CAT(b, c))` are the one term `CAT(a, b, c)`;
//! - `OP_PICK` and `OP_ROLL` with a computed index are functions of the index and the items it can reach, when
//!   the index has an upper bound: `<c> OP_AND`, `<c> OP_MIN`, `<c> OP_MOD`, a comparison or a constant.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use crate::check::op_tx_effect;
use crate::disasm::instruction_text;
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
    /// `then` where `cond` is true, else `other`: what a branch leaves.
    Select { cond: TermId, then: TermId, other: TermId },
    /// Items that a read with a computed index can reach, the nearest first: an operand of `OP_PICK` only.
    Items(Vec<TermId>),
}

/// The conditions an instruction runs under: for each branch around it, the condition and the side, sorted.
pub(crate) type Guard = Vec<(TermId, bool)>;

/// An opcode applied to operands under conditions: what a script does besides moving items.
pub(crate) type Application = (u8, Vec<TermId>, Guard);

/// `OP_ADD`, `OP_MUL`, `OP_AND`, `OP_OR`, `OP_XOR`, `OP_EQUAL`, `OP_EQUALVERIFY`, `OP_BOOLAND`, `OP_BOOLOR`,
/// `OP_NUMEQUAL`, `OP_NUMEQUALVERIFY`, `OP_NUMNOTEQUAL`, `OP_MIN`, `OP_MAX`.
pub(crate) const COMMUTATIVE: [u8; 14] =
    [0x93, 0x95, 0x84, 0x85, 0x86, 0x87, 0x88, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0xa3, 0xa4];

pub(crate) const OP_CAT: u8 = 0x7e;
pub(crate) const OP_IF: u8 = 0x63;
/// What stands for the opcode where raw instructions are applied: their code is the first operand.
pub(crate) const RAW: u8 = 0x50;
/// Raw instructions: their code, how many items they take from the stack and from the altstack, and how many
/// they leave.
pub(crate) type Block = (Vec<u8>, usize, usize, usize);

/// The code of raw instructions that read a table: a function of `k`, the items between the table's entry 0 and
/// the deepest operand, called at most once for each `k`.
pub(crate) struct Reading {
    code: Box<dyn Fn(usize) -> Vec<u8> + Send + Sync>,
    made: Mutex<HashMap<usize, Arc<[u8]>>>,
}

impl Reading {
    pub(crate) fn new(code: impl Fn(usize) -> Vec<u8> + Send + Sync + 'static) -> Reading {
        Reading { code: Box::new(code), made: Mutex::new(HashMap::new()) }
    }

    /// The code for `k`.
    pub(crate) fn bytes(&self, k: usize) -> Arc<[u8]> {
        let mut made = self.made.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        made.entry(k).or_insert_with(|| (self.code)(k).into()).clone()
    }
}

// A panic in the closure leaves only the cache, which holds finished code, so a program stays usable across
// `catch_unwind` as it was before raw code could read a table.
impl std::panic::UnwindSafe for Reading {}
impl std::panic::RefUnwindSafe for Reading {}

/// What a raw operation runs: fixed code, or code that reads a table, with the table's entries bottom to top.
pub(crate) enum RawCode {
    Fixed(Vec<u8>),
    Reading { reading: usize, layout: Vec<TermId> },
}

/// A raw operation of a program: the check takes its code for it where the operands are on top, in order, and
/// its hints on top of the altstack, the first on top.
pub(crate) struct RawOp {
    pub(crate) operands: Vec<TermId>,
    pub(crate) hints: Vec<TermId>,
    /// What is applied: the code (for a reading, at `k` = 0), the table's entries for a reading, the operands,
    /// and the hints as one item, if there are any.
    pub(crate) args: Vec<TermId>,
    pub(crate) leaves: u8,
    pub(crate) code: RawCode,
}

/// The raw instructions of a program, indexed for the check: each raw operation by its last operand and its first
/// instruction (by its first instruction alone without operands), and each kind of raw instructions by its first
/// instruction, for the messages of a script that runs them on other operands.
#[derive(Default)]
pub(crate) struct Raws {
    pub(crate) blocks: Vec<Block>,
    by_bytes: HashMap<Vec<u8>, usize>,
    by_first: HashMap<Vec<u8>, Vec<usize>>,
    pub(crate) ops: Vec<RawOp>,
    by_top: HashMap<TermId, HashMap<Vec<u8>, Vec<usize>>>,
    none: HashMap<Vec<u8>, Vec<usize>>,
    reading_top: HashMap<TermId, Vec<usize>>,
    reading_none: Vec<usize>,
    pub(crate) readings: Vec<Arc<Reading>>,
}

/// The first instruction of `code`, which must decode as instructions without macros.
pub(crate) fn first_instruction(code: &[u8]) -> Result<Vec<u8>, String> {
    let d = decode(code).map_err(|e| format!("raw instructions: {e}"))?;
    if !d.bodies.is_empty() || d.main.iter().any(|(t, _)| !matches!(t, Token::Op(_))) {
        return Err("raw instructions without macros".into());
    }
    match d.main.first() {
        Some((Token::Op(instruction), _)) => Ok(instruction.to_vec()),
        _ => Err("no instructions".into()),
    }
}

impl Raws {
    pub(crate) fn is_empty(&self) -> bool {
        self.blocks.is_empty() && self.ops.is_empty()
    }

    /// Adds raw instructions that take so many items from the stack and from the altstack, and leave so many; the
    /// same code always takes and leaves as many.
    pub(crate) fn block(&mut self, code: &[u8], takes: usize, hints: usize, leaves: usize) -> Result<(), String> {
        match self.by_bytes.get(code) {
            Some(&b) if self.blocks[b] != (code.to_vec(), takes, hints, leaves) => {
                Err("the same raw instructions take or leave another number of items".into())
            }
            Some(_) => Ok(()),
            None => {
                let first = first_instruction(code)?;
                self.by_bytes.insert(code.to_vec(), self.blocks.len());
                self.by_first.entry(first).or_default().push(self.blocks.len());
                self.blocks.push((code.to_vec(), takes, hints, leaves));
                Ok(())
            }
        }
    }

    /// Adds a raw operation.
    pub(crate) fn op(&mut self, op: RawOp) -> Result<(), String> {
        let at = self.ops.len();
        match (&op.code, op.operands.last()) {
            (RawCode::Fixed(code), Some(&top)) => {
                let first = first_instruction(code)?;
                self.by_top.entry(top).or_default().entry(first).or_default().push(at);
            }
            (RawCode::Fixed(code), None) => self.none.entry(first_instruction(code)?).or_default().push(at),
            (RawCode::Reading { .. }, Some(&top)) => self.reading_top.entry(top).or_default().push(at),
            (RawCode::Reading { .. }, None) => self.reading_none.push(at),
        }
        self.ops.push(op);
        Ok(())
    }

    /// The raw operation whose code `script` holds at `at`, starting with `instruction`, with its operands on top
    /// of `stack`, the longest if several are: its length, what is applied and how many items it leaves. A reading
    /// finds its table below the operands, the entries next to each other in order, the nearest such place whose
    /// code for its `k` is there.
    fn here(
        &self,
        stacks: (&[TermId], &[TermId]),
        script: &[u8],
        at: usize,
        instruction: &[u8],
    ) -> Option<(usize, usize)> {
        self.all_here(stacks, script, at, instruction).first().copied()
    }

    /// Every raw operation [`here`](Self::here) could take, the longest first.
    fn all_here(
        &self,
        (stack, alt): (&[TermId], &[TermId]),
        script: &[u8],
        at: usize,
        instruction: &[u8],
    ) -> Vec<(usize, usize)> {
        let (n, m) = (stack.len(), alt.len());
        let top = stack.last();
        let on_top = |op: &RawOp| {
            op.operands.len() <= n
                && stack[n - op.operands.len()..] == op.operands[..]
                && op.hints.len() <= m
                && alt[m - op.hints.len()..].iter().rev().eq(&op.hints)
        };
        let mut found: Vec<(usize, usize)> = Vec::new();
        let mut consider = |i: usize, bytes: &[u8]| {
            if script[at..].starts_with(bytes) {
                found.push((bytes.len(), i));
            }
        };
        let fixed = top.and_then(|t| self.by_top.get(t)).and_then(|m| m.get(instruction));
        for &i in fixed.into_iter().flatten().chain(self.none.get(instruction).into_iter().flatten()) {
            if let (true, RawCode::Fixed(code)) = (on_top(&self.ops[i]), &self.ops[i].code) {
                consider(i, code);
            }
        }
        let reading = top.and_then(|t| self.reading_top.get(t)).into_iter().flatten().chain(&self.reading_none);
        for &i in reading {
            let op = &self.ops[i];
            let RawCode::Reading { reading, layout } = &op.code else { continue };
            if !on_top(op) {
                continue;
            }
            let (below, len) = (n - op.operands.len(), layout.len());
            let entry0 = layout[len - 1];
            for p in (len - 1..below).rev() {
                if stack[p] == entry0 && stack[p + 1 - len..=p] == layout[..] {
                    let bytes = self.readings[*reading].bytes(below - 1 - p);
                    if script[at..].starts_with(&bytes) {
                        consider(i, &bytes);
                        break;
                    }
                }
            }
        }
        found.sort_by_key(|f| std::cmp::Reverse(f.0));
        found
    }

    /// The longest kind of raw instructions that `script` holds at `at`, whatever is on the stack.
    fn any_here(&self, script: &[u8], at: usize, instruction: &[u8]) -> Option<&Block> {
        let here = self.by_first.get(instruction).into_iter().flatten().map(|&b| &self.blocks[b]);
        here.filter(|b| script[at..].starts_with(&b.0)).max_by_key(|b| b.0.len())
    }
}

/// The instructions of `code` on one line, cut off where they get long.
pub(crate) fn listed(code: &[u8]) -> String {
    let all = decode(code).map(|d| d.main).unwrap_or_default();
    let words = all.iter().filter_map(|(t, _)| match t {
        Token::Op(instruction) => Some(instruction_text(instruction, false)),
        _ => None,
    });
    let mut text = words.collect::<Vec<_>>().join(" ");
    if text.len() > RAW_SHOWN {
        text.truncate((0..=RAW_SHOWN).rev().find(|&n| text.is_char_boundary(n)).unwrap_or(0));
        text.push('…');
    }
    text
}

/// Opcodes that leave 0 or 1: `OP_EQUAL`, `OP_NOT`, `OP_0NOTEQUAL`, `OP_BOOLAND`, `OP_BOOLOR`, the numeric
/// comparisons, `OP_WITHIN`, `OP_CHECKSIG`, `OP_CHECKSIGFROMSTACK`.
pub(crate) const BOOLEAN: [u8; 14] =
    [0x87, 0x91, 0x92, 0x9a, 0x9b, 0x9c, 0x9e, 0x9f, 0xa0, 0xa1, 0xa2, 0xa5, 0xac, 0xcc];

/// The most items a computed `OP_PICK` or `OP_ROLL` index may reach.
const MAX_WINDOW: u64 = 16;
/// How many characters of a term a message shows.
const SHOWN: usize = 160;
/// How many characters of raw instructions a message or a listing shows.
const RAW_SHOWN: usize = 48;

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

    /// How many terms there are: the ids below it. A term has a higher id than the terms it is made of.
    pub(crate) fn len(&self) -> usize {
        self.terms.len()
    }

    /// `then` where `cond` is true, else `other`.
    pub(crate) fn select(&mut self, cond: TermId, then: TermId, other: TermId) -> TermId {
        match then == other {
            true => then,
            false => self.intern(Term::Select { cond, then, other }),
        }
    }

    /// An upper bound of the term as a number, if one is known.
    pub(crate) fn bound(&self, id: TermId) -> Option<u64> {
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
            Term::Select { then, other, .. } => Some(self.bound(*then)?.max(self.bound(*other)?)),
            Term::Items(_) => None,
        }
    }

    /// The term as an expression: `CAT(a, SHA256(b))`, cut off where it gets long. `names` gives the terms that
    /// have one.
    pub(crate) fn show(&self, id: TermId, names: &HashMap<TermId, String>) -> String {
        let mut out = String::new();
        self.write(id, names, &mut out);
        if out.len() > SHOWN {
            out.truncate((0..=SHOWN).rev().find(|&n| out.is_char_boundary(n)).unwrap_or(0));
            out.push('…');
        }
        out
    }

    /// Writes what is applied to `args`: the name of the opcode, or the raw instructions. Gives its operands.
    pub(crate) fn applied<'a>(&self, op: u8, args: &'a [TermId], out: &mut String) -> &'a [TermId] {
        match (op, args.first().map(|&code| self.get(code))) {
            (RAW, Some(Term::Const(code))) => {
                out.push_str(&format!("raw[{}]", listed(code)));
                &args[1..]
            }
            _ => {
                let name = Opcode::from_u8(op).name();
                out.push_str(name.strip_prefix("OP_").unwrap_or(name));
                args
            }
        }
    }

    fn write(&self, id: TermId, names: &HashMap<TermId, String>, out: &mut String) {
        // a term can hold another many times over
        if out.len() > SHOWN {
            return;
        }
        if let Some(name) = names.get(&id) {
            return out.push_str(name);
        }
        match self.get(id) {
            Term::Input(name) => out.push_str(name),
            // a number without trailing zero bytes reads as the number; long data as its length
            Term::Const(data) => match le_number(data) {
                Some(n) if data.last() != Some(&0) => out.push_str(&n.to_string()),
                _ if data.len() > 8 => out.push_str(&format!("<{}B>", data.len())),
                _ => out.push_str(&format!("0x{}", data.iter().map(|b| format!("{b:02x}")).collect::<String>())),
            },
            Term::App { op, args, out: which } => {
                let args = self.applied(*op, args, out);
                if *which > 0 {
                    out.push_str(&format!("#{which}"));
                }
                for (i, &arg) in args.iter().enumerate() {
                    out.push_str(if i == 0 { "(" } else { ", " });
                    self.write(arg, names, out);
                }
                out.push_str(if args.is_empty() { "()" } else { ")" });
            }
            Term::Select { cond, then, other } => {
                for (before, &part) in ["(", " ? ", " : "].into_iter().zip([cond, then, other]) {
                    out.push_str(before);
                    self.write(part, names, out);
                }
                out.push(')');
            }
            Term::Items(items) => {
                for (i, &item) in items.iter().enumerate() {
                    out.push_str(if i == 0 { "[" } else { ", " });
                    self.write(item, names, out);
                }
                out.push(']');
            }
        }
    }
}

/// `applications` without what branches repeat: an opcode that both sides of a branch apply to the same operands
/// is applied whatever the condition, and one applied under some conditions is covered by the same under fewer.
pub(crate) fn settle(applications: BTreeSet<Application>) -> BTreeSet<Application> {
    let mut groups: BTreeMap<(u8, Vec<TermId>), Vec<Guard>> = BTreeMap::new();
    for (op, args, guard) in applications {
        groups.entry((op, args)).or_default().push(guard);
    }
    let mut out = BTreeSet::new();
    for ((op, args), mut guards) in groups {
        while guards.len() > 1 {
            let covered = |g: &Guard| guards.iter().any(|h| h.len() < g.len() && h.iter().all(|c| g.contains(c)));
            if let Some(at) = guards.iter().position(covered) {
                guards.remove(at);
                continue;
            }
            // two that differ in the side of one branch
            let mut both = None;
            'pairs: for (i, g) in guards.iter().enumerate() {
                for k in 0..g.len() {
                    let mut other = g.clone();
                    other[k].1 = !other[k].1;
                    other.sort_unstable();
                    if let Some(j) = guards.iter().position(|h| *h == other) {
                        both = Some((i, j, k));
                        break 'pairs;
                    }
                }
            }
            let Some((i, j, k)) = both else { break };
            guards[i].remove(k);
            guards.remove(j);
        }
        out.extend(guards.into_iter().map(|guard| (op, args.clone(), guard)));
    }
    out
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
    /// The branches the next instruction is inside of, outermost first.
    pub(crate) guard: Guard,
    /// The raw instructions a script may hold: they are applied as one, and not looked into. A raw operation is
    /// taken where its code is and its operands are on top; with `any_raw` also, failing that, any raw
    /// instructions there on whatever is on top, for what a wrong script does.
    pub(crate) raws: Option<Arc<Raws>>,
    pub(crate) any_raw: bool,
    /// The program has tables: every `OP_PICK` with a computed index is read as a read of one.
    pub(crate) tables: bool,
    /// While [`Machine::search_script`] runs: the applications a script may make, an application outside them
    /// (`pruned`), and those made since the search began, to take back.
    allowed: Option<&'a BTreeSet<Application>>,
    pruned: bool,
    log: Option<Vec<Application>>,
}

/// An `OP_IF` whose `OP_ENDIF` has not come.
#[derive(Clone)]
struct Open {
    cond: TermId,
    /// `OP_NOTIF`: the first side runs where the condition is false.
    negated: bool,
    /// The stacks after the condition was taken.
    before: (Vec<TermId>, Vec<TermId>),
    /// The stacks the first side left, once `OP_ELSE` came.
    first: Option<(Vec<TermId>, Vec<TermId>)>,
}

impl<'a> Machine<'a> {
    pub(crate) fn new(terms: &'a mut Terms, stack: Vec<TermId>, alt: Vec<TermId>) -> Self {
        let (applied, guard) = (BTreeSet::new(), Vec::new());
        let (raws, any_raw, tables, allowed, pruned, log) = (None, false, false, None, false, None);
        Machine { terms, stack, alt, applied, guard, raws, any_raw, tables, allowed, pruned, log }
    }

    /// Runs `code` with its branches, calling `each` after every instruction. Fails as [`Machine::run`] does, and
    /// on a branch whose sides leave stacks of different sizes.
    pub(crate) fn run_script(&mut self, code: &[u8], mut each: impl FnMut(&Self, &[u8])) -> Result<(), String> {
        let d = decode(code).map_err(|e| e.to_string())?;
        if !d.bodies.is_empty() {
            return Err("macro declarations cannot be run on terms".into());
        }
        let (mut open, mut done): (Vec<Open>, usize) = (Vec::new(), 0);
        for &(t, at) in &d.main {
            if at < done {
                continue;
            }
            let Token::Op(instruction) = t else { unreachable!("no declarations") };
            let fail = |e: String| format!("byte {at}: {e}");
            // raw instructions, the longest that are here
            if let Some(raws) = self.raws.clone() {
                if let Some((len, i)) = raws.here((&self.stack, &self.alt), code, at, instruction) {
                    self.take_raw(&raws.ops[i]);
                    done = at + len;
                    each(self, &code[at..done]);
                    continue;
                }
                if let Some((block, takes, hints, leaves)) =
                    raws.any_here(code, at, instruction).filter(|_| self.any_raw)
                {
                    if self.stack.len() < *takes {
                        return Err(fail("the raw instructions reach below the stack".into()));
                    }
                    if self.alt.len() < *hints {
                        return Err(fail("the raw instructions reach below the altstack".into()));
                    }
                    let operands = self.stack.split_off(self.stack.len() - takes);
                    let mut taken = self.alt.split_off(self.alt.len() - hints);
                    taken.reverse();
                    done = at + block.len();
                    let block = self.terms.intern(Term::Const(block.clone()));
                    let mut args = [vec![block], operands].concat();
                    if !taken.is_empty() {
                        args.push(self.terms.intern(Term::Items(taken)));
                    }
                    self.apply(RAW, args, *leaves as u8);
                    each(self, &code[at..done]);
                    continue;
                }
            }
            self.ordinary(instruction, &mut open).map_err(fail)?;
            each(self, instruction);
        }
        match open.is_empty() {
            true => Ok(()),
            false => Err("OP_IF without OP_ENDIF".into()),
        }
    }

    /// Runs `code` as [`run_script`](Self::run_script) does, but where raw code is found, also as the shorter raw
    /// code there and as ordinary instructions, until a way of running it applies only what `allowed` holds (outside
    /// branches, `OP_CAT` aside) and `accept` takes the end: whether one does, within `budget` steps back. Every way
    /// is a true reading of the script, so any that passes may be taken; this finds one where code of the program
    /// looks like raw code with its operands on top (a copy with `OP_DUP` before raw code that is `OP_DUP`).
    pub(crate) fn search_script(
        &mut self,
        code: &[u8],
        allowed: &'a BTreeSet<Application>,
        accept: impl Fn(&Self) -> bool,
        budget: usize,
    ) -> bool {
        /// Where the search may go another way: the token, its ways (raw operations, then none), the next to try,
        /// and the state before it.
        struct Choice {
            i: usize,
            ways: Vec<Option<(usize, usize)>>,
            next: usize,
            state: (Vec<TermId>, Vec<TermId>, Guard, Vec<Open>, usize),
        }
        /// The ways back that are kept: a wrong way shows within a few operations.
        const KEPT: usize = 256;
        let (Ok(d), Some(raws)) = (decode(code), self.raws.clone()) else { return false };
        let tokens: Vec<(&[u8], usize)> = d
            .main
            .iter()
            .filter_map(|&(t, at)| match t {
                Token::Op(instruction) => Some((instruction, at)),
                _ => None,
            })
            .collect();
        if !d.bodies.is_empty() || tokens.len() != d.main.len() {
            return false;
        }
        let token_at = |at: usize| tokens.partition_point(|t| t.1 < at);
        (self.allowed, self.pruned, self.log) = (Some(allowed), false, Some(Vec::new()));
        let mut open: Vec<Open> = Vec::new();
        let mut choices: std::collections::VecDeque<Choice> = std::collections::VecDeque::new();
        let (mut i, mut resume, mut back) = (0, None, 0);
        let passed = loop {
            let ok = if let Some(k) = resume.take() {
                let c: &Choice = choices.back().expect("a choice");
                let (instruction, at) = tokens[c.i];
                match c.ways[k] {
                    Some((len, op)) => {
                        self.take_raw(&raws.ops[op]);
                        i = token_at(at + len);
                        true
                    }
                    None => {
                        i = c.i + 1;
                        self.ordinary(instruction, &mut open).is_ok()
                    }
                }
            } else if i == tokens.len() {
                if open.is_empty() && accept(self) {
                    break true;
                }
                false
            } else {
                let (instruction, at) = tokens[i];
                let found = raws.all_here((&self.stack, &self.alt), code, at, instruction);
                if found.is_empty() {
                    i += 1;
                    self.ordinary(instruction, &mut open).is_ok()
                } else {
                    let log = self.log.as_ref().map_or(0, Vec::len);
                    let state = (self.stack.clone(), self.alt.clone(), self.guard.clone(), open.clone(), log);
                    let mut ways: Vec<Option<(usize, usize)>> = found.into_iter().map(Some).collect();
                    ways.push(None);
                    let (len, op) = ways[0].expect("found");
                    choices.push_back(Choice { i, ways, next: 1, state });
                    if choices.len() > KEPT {
                        choices.pop_front();
                    }
                    self.take_raw(&raws.ops[op]);
                    i = token_at(at + len);
                    true
                }
            };
            if ok && !std::mem::take(&mut self.pruned) {
                continue;
            }
            self.pruned = false;
            while choices.back().is_some_and(|c| c.next == c.ways.len()) {
                choices.pop_back();
            }
            back += 1;
            let Some(c) = choices.back_mut().filter(|_| back <= budget) else { break false };
            let (stack, alt, guard, before, log) = c.state.clone();
            (self.stack, self.alt, self.guard, open) = (stack, alt, guard, before);
            for application in self.log.as_mut().expect("a log").split_off(log) {
                self.applied.remove(&application);
            }
            resume = Some(c.next);
            c.next += 1;
        };
        (self.allowed, self.log) = (None, None);
        passed
    }

    /// Takes the operands and the hints of a raw operation and leaves its results.
    fn take_raw(&mut self, op: &RawOp) {
        self.stack.truncate(self.stack.len() - op.operands.len());
        self.alt.truncate(self.alt.len() - op.hints.len());
        self.apply(RAW, op.args.clone(), op.leaves);
    }

    /// Runs an instruction that is not raw: a branch opens, changes side or closes, or an opcode runs.
    fn ordinary(&mut self, instruction: &[u8], open: &mut Vec<Open>) -> Result<(), String> {
        match instruction[0] {
            // OP_IF, OP_NOTIF
            byte @ (0x63 | 0x64) => {
                let cond = self.pop(Opcode::from_u8(byte))?;
                self.apply(OP_IF, vec![cond], 0);
                let before = (self.stack.clone(), self.alt.clone());
                open.push(Open { cond, negated: byte == 0x64, before, first: None });
                self.guard.push((cond, byte == 0x63));
            }
            // OP_ELSE
            0x67 => {
                let o = open.last_mut().filter(|o| o.first.is_none());
                let o = o.ok_or("OP_ELSE without OP_IF, or a second OP_ELSE")?;
                let (stack, alt) = o.before.clone();
                o.first = Some((std::mem::replace(&mut self.stack, stack), std::mem::replace(&mut self.alt, alt)));
                let side = self.guard.last_mut().expect("a branch is open");
                side.1 = !side.1;
            }
            // OP_ENDIF
            0x68 => {
                let o = open.pop().ok_or("OP_ENDIF without OP_IF")?;
                self.guard.pop();
                let last = (std::mem::take(&mut self.stack), std::mem::take(&mut self.alt));
                let (first, second) = match o.first {
                    Some(first) => (first, last),
                    None => (last, o.before),
                };
                let (yes, no) = if o.negated { (second, first) } else { (first, second) };
                if yes.0.len() != no.0.len() || yes.1.len() != no.1.len() {
                    return Err("the two sides of the branch leave stacks of different sizes".into());
                }
                let mut merge = |yes: Vec<TermId>, no: Vec<TermId>| {
                    let both = yes.into_iter().zip(no);
                    both.map(|(then, other)| self.terms.select(o.cond, then, other)).collect::<Vec<_>>()
                };
                (self.stack, self.alt) = (merge(yes.0, no.0), merge(yes.1, no.1));
            }
            _ => self.step(instruction)?,
        }
        Ok(())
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
        let mut guard = self.guard.clone();
        guard.sort_unstable();
        guard.dedup();
        let application = (op, args, guard);
        if let Some(allowed) = self.allowed {
            // an opcode outside every branch that the program does not apply so: the check would fail
            let outside = application.2.is_empty() && op != OP_CAT && op != OP_IF;
            self.pruned |= outside && !allowed.contains(&application);
        }
        if self.applied.insert(application.clone()) {
            if let Some(log) = &mut self.log {
                log.push(application);
            }
        }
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
        if !roll {
            if let Some((i, offset, bound)) = self.read(index) {
                return self.pick_read(index, i, offset, bound);
            }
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

impl Machine<'_> {
    /// An `OP_PICK` index read as a read of a table: a bounded index, or one plus a constant (`<c> OP_ADD`), as the
    /// index, the constant and the bound. Not where the rule for a window of operands holds: a bounded index of
    /// fewer than [`MAX_WINDOW`] items, in a program without tables.
    fn read(&self, index: TermId) -> Option<(TermId, u64, u64)> {
        let constant = |id: TermId| match self.terms.get(id) {
            Term::Const(data) => le_number(data),
            _ => None,
        };
        if let Some(bound) = self.terms.bound(index) {
            return (self.tables || bound >= MAX_WINDOW).then_some((index, 0, bound));
        }
        let Term::App { op: 0x93, args, .. } = self.terms.get(index) else { return None };
        let &[a, b] = &args[..] else { return None };
        let (i, c) = match (constant(a), constant(b)) {
            (Some(c), None) => (b, c),
            (None, Some(c)) => (a, c),
            _ => return None,
        };
        Some((i, c, self.terms.bound(i)?))
    }

    /// `OP_PICK` of the item `offset + index` below the top (`whole`), `index` at most `bound`: the result is a function of
    /// the index and of the items at depths `offset` to `offset + bound`, nearest first, held as one term. The
    /// addition of the offset, which cannot fail on a bounded index, is not counted as applied: a read at any
    /// offset of the same items with the same index is the same read.
    fn pick_read(&mut self, whole: TermId, index: TermId, offset: u64, bound: u64) -> Result<(), String> {
        let n = self.stack.len() as u64;
        if offset.checked_add(bound).map_or(true, |last| last >= n) {
            return Err("OP_PICK can reach below the stack".into());
        }
        let items: Vec<TermId> = (offset..=offset + bound).map(|d| self.stack[(n - 1 - d) as usize]).collect();
        if offset > 0 {
            let Term::App { args, .. } = self.terms.get(whole).clone() else { unreachable!("an addition") };
            let mut guard = self.guard.clone();
            guard.sort_unstable();
            guard.dedup();
            self.applied.remove(&(0x93, args, guard));
        }
        let items = self.terms.intern(Term::Items(items));
        self.apply(0x79, vec![index, items], 1);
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

    /// What the check takes for granted about the opcodes holds of Bitcoin Core's interpreter: the operands of
    /// the [`COMMUTATIVE`] opcodes may come in either order, and `OP_CAT` may be grouped either way.
    #[test]
    #[ignore = "needs GSR_BITCOIN_UTIL"]
    fn consensus_has_the_opcodes_the_check_knows() {
        use crate::evalscript::{each, Core, Random};
        let core = Core::new();
        let mut random = Random::new(2);
        let cases: Vec<(u8, Vec<u8>, Vec<u8>)> = COMMUTATIVE
            .iter()
            .flat_map(|&op| (0..300).map(|_| (op, random.item(), random.item())).collect::<Vec<_>>())
            .collect();
        let ways = each(&cases, |(op, a, b)| {
            (core.run(&[*op], &[a.clone(), b.clone()]).ok(), core.run(&[*op], &[b.clone(), a.clone()]).ok())
        });
        let mut passed = 0;
        for ((op, a, b), (one, other)) in cases.iter().zip(ways) {
            assert_eq!(one, other, "{op:#x} on {a:x?} and {b:x?}");
            passed += one.is_some() as usize;
        }
        // the two rules among them fail on most pairs
        assert!(passed > 12 * 290, "{passed}");
        // an opcode that is not among them tells the orders apart
        assert_ne!(core.run(&[0x94], &[vec![5], vec![3]]).ok(), core.run(&[0x94], &[vec![3], vec![5]]).ok());
        let triples: Vec<[Vec<u8>; 3]> = (0..300).map(|_| [random.item(), random.item(), random.item()]).collect();
        let grouped = each(&triples, |items| {
            // a b c CAT CAT against a b CAT c CAT, with c on the altstack meanwhile
            let right_first = core.run(&[OP_CAT, OP_CAT], items);
            let left_first = core.run(&[0x6b, OP_CAT, 0x6c, OP_CAT], items);
            (right_first, left_first)
        });
        for (items, (one, other)) in triples.iter().zip(grouped) {
            assert_eq!(one.as_deref(), Ok(&[items.concat()][..]), "{items:x?}");
            assert_eq!(one, other, "{items:x?}");
        }
    }
}
