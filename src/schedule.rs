//! Stack scheduling: straight-line code over named values ([`Program`]), turned into stack code of few bytes
//! ([`schedule`]). `docs/stack-scheduling.md` has the program format, the check and the search in full.
//!
//! What an operation computes is found by running its instructions on terms (`symbolic`), so the search knows
//! without being told that `OP_SIZE` keeps its operand, that the operands of `OP_ADD` come in either order, and
//! that two operations running the same instructions on the same values give one value. The same run is the check:
//! [`Program::verify`] runs a script on the named inputs and compares what it leaves, and every opcode it applies,
//! with the program. `schedule` returns nothing that fails it; it does not rely on the search.
//!
//! The search goes through the stack states by bytes spent, keeping the `beam` best of each size. A state ranks by
//! the bytes of the operations still to run, the copies missing or in surplus, and the items that are not in the
//! order they are due in: on top what the next operation takes, at the bottom the outputs. The search is not
//! exhaustive: a wider beam can find a shorter script, and a program of more than about fifteen operations comes
//! out a few bytes shorter when it is scheduled in pieces with the stacks between them fixed. A program above the
//! limits of the search is scheduled by [`schedule_greedy`](crate::schedule_greedy) (`src/greedy.rs`), and the
//! result searched window by window (`src/window.rs`).

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hash, Hasher};

use crate::disasm::instruction_text;
use crate::greedy::Wide;
use crate::opcodes::{Class, Opcode};
use crate::script::{decode, minimal_push, Token};
use crate::sizes::{sizes, Size, Wrong};
use crate::symbolic::{
    assemble, first_instruction, listed, settle, Application, Guard, Machine, RawCode, RawOp, Raws, Reading, Term,
    TermId, Terms, OP_CAT, OP_IF, RAW,
};
use std::sync::Arc;

/// The beam widths [`schedule`] tries by default.
pub const DEFAULT_BEAMS: [usize; 3] = [300, 1000, 3000];

/// The most operations and values a program may have for the search, not counting the values that it leaves in
/// place at the bottom of the stack and only reads ([`Compact::pinned`]); all values together at most 256.
const MAX_LINES: usize = 128;
const MAX_VALUES: usize = 250;
/// The most entries a table may have: each read is checked as a function of its index and of the entries it
/// can reach, held as one term of up to this many items; the stacks hold at most 32,768 items.
const MAX_TABLE: usize = 4096;
/// An operation without operands of at most this many bytes may run again instead of being copied.
const REPEAT_BYTES: usize = 2;
/// How a state's rank weighs (outputs in the wrong order, items not in the order they are due), in twentieths of
/// a byte each: the rankings every beam width is searched with.
const RANKINGS: [(u32, u32); 2] = [(5, 10), (0, 10)];

/// What [`schedule_for`] makes small.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Cost {
    /// The bytes of the script; of two that are as long, the one with fewer varops.
    #[default]
    Bytes,
    /// The varops of the copies, moves and pushes (BIP 440, with the sizes of the values); of two that cost as
    /// much, the shorter script. For a spend whose weight its varops set.
    Varops,
}

// The BIP 440 prices of what the search chooses (`src/script/varops.h` of the gsr branch).
/// Every opcode.
pub(crate) const BASE: u64 = 300;
/// The length a value is priced at when nothing bounds it.
const UNSIZED_BYTES: u64 = 32;
/// The span of a depth for `OP_PICK` and `OP_ROLL`: one word.
const DEPTH_SPAN: u64 = 8;

/// The bytes of the 64-bit words that hold a value of at most `bytes` bytes.
fn span(bytes: Option<u32>) -> u64 {
    bytes.map_or(UNSIZED_BYTES, u64::from).div_ceil(8) * 8
}

/// A value written to the stack: a push or a copy.
pub(crate) fn write(span: u64) -> u64 {
    800 + 7 * span
}

/// A number read from the stack.
fn read(span: u64) -> u64 {
    350 + 2 * span
}

/// The instructions a read of a table runs between its index and its `OP_PICK` when `k` items lie between the
/// index and the table: `<k> OP_ADD`, nothing for none.
pub(crate) fn offset(k: usize) -> Vec<u8> {
    match k {
        0 => Vec::new(),
        k => [minimal_push(k as u64), vec![OP_ADD]].concat(),
    }
}

/// The varops of [`offset`]`(k)`: the push of `k`, and an `OP_ADD` of two numbers of one word (an index is
/// below 4,096), with `substituted` more for each of the two instructions.
pub(crate) fn offset_varops(k: usize, substituted: u64) -> u64 {
    match k {
        0 => 0,
        _ => {
            BASE + write(DEPTH_SPAN)
                + BASE
                + 2 * read(DEPTH_SPAN)
                + 200
                + 3 * DEPTH_SPAN
                + write(DEPTH_SPAN)
                + 2 * substituted
        }
    }
}

/// The top `entries` items of a stack taken off and put back.
fn shift(entries: u64) -> u64 {
    200 + 23 * entries
}

/// Straight-line code over named values: the items on the stack and altstack before and after, and operations,
/// each with the instructions it runs, the values it takes from the top of the stack and the values it leaves.
///
/// ```text
/// in  prefix node j         # bottom to top; `in a b | c d` also names the altstack
/// out prefix next j2
/// a    = prefix j : CAT     # results = operands : instructions
/// b    = a node   : CAT
/// next = b        : SHA256 16 LEFT
/// j2   = j        : 1ADD
///      = next j2  : EQUALVERIFY   (an operation without results only has to run)
/// drop j2                   # a result that is meant to go unused
/// start = node              # another name for a value
/// hint q:32                 # a value from the witness whose place the scheduler chooses
/// ```
///
/// Instructions are written as [`disasm`](crate::disasm) lists them: opcode names with or without `OP_`, numbers
/// in decimal, data as `0x…`. They may reach only their operands and must run straight through (no `OP_DEPTH`,
/// conditionals or macros); every result must be used or named in a `drop` line. `docs/stack-scheduling.md` has
/// the rules in full.
#[derive(Clone)]
pub struct Program {
    terms: Terms,
    names: HashMap<TermId, String>,
    /// The terms on the stack and altstack before and after.
    before: (Vec<TermId>, Vec<TermId>),
    after: (Vec<TermId>, Vec<TermId>),
    operations: usize,
    /// Why the program can be verified but not scheduled: it has branches.
    unschedulable: Option<String>,
    /// The values and operations with indices of any size, for any program that can be scheduled.
    pub(crate) wide: Option<Box<Wide>>,
    /// The same with the indices of the search, for a program within its limits.
    pub(crate) compact: Option<Box<Compact>>,
    applications: BTreeSet<Application>,
    /// The raw instructions of the program.
    pub(crate) raws: Arc<Raws>,
    /// Every name with the size of its value, in words.
    sizes: Vec<(String, String)>,
    /// The sizes declared for inputs that no rule of the program establishes, as written.
    given: Vec<String>,
    /// The hints, in the order declared, with their terms; and once they are placed, their order on the altstack
    /// from its top: the order they are read in.
    hints: Vec<String>,
    hint_terms: Vec<TermId>,
    placed: Option<Vec<String>>,
    /// The hints each raw operation that takes hints takes, the first on top.
    taken: Vec<Vec<String>>,
    /// The altstack inputs below the hints.
    alt_inputs: usize,
    /// The names of the tables: with one, a computed `OP_PICK` is read as a read of a table.
    tables: Vec<String>,
}

/// A program as the search takes it: values as `u8` indices, at most 128 operations and 250 values, and nothing
/// of the text. A whole program has one, and so has a window of a longer one.
#[derive(Clone)]
pub(crate) struct Compact {
    pub(crate) input: (Vec<u8>, Vec<u8>),
    pub(crate) output: (Vec<u8>, Vec<u8>),
    pub(crate) lines: Vec<Line>,
    /// Per value: whether a repeatable operation gives it.
    pub(crate) repeatable: Vec<bool>,
    /// Per value: the bytes of the 64-bit words that hold it, at most, for its varops.
    pub(crate) spans: Vec<u64>,
}

impl Compact {
    /// The program with the indices of the search, if it is within its limits.
    pub(crate) fn of(wide: &Wide) -> Option<Compact> {
        // raw code that takes hints goes to the greedy scheduler and the windows, which keep its hints in order
        // the values at the bottom that stay in place and are only read are not in the search's states
        let pinned = pinnable(&wide.input, &wide.output, |v: u32| wide.repeatable[v as usize], &wide.lines);
        let pinned = if pinned < PINNED_LEAST { 0 } else { pinned };
        let values = wide.repeatable.len();
        if wide.lines.len() > MAX_LINES
            || values - pinned > MAX_VALUES
            || values > 256
            || wide.lines.iter().any(Line::takes)
        {
            return None;
        }
        let narrow = |items: &[u32]| items.iter().map(|&v| v as u8).collect::<Vec<u8>>();
        Some(Compact {
            input: (narrow(&wide.input.0), narrow(&wide.input.1)),
            output: (narrow(&wide.output.0), narrow(&wide.output.1)),
            lines: wide.lines.iter().map(Line::narrow).collect(),
            repeatable: wide.repeatable.clone(),
            spans: wide.spans.clone(),
        })
    }
}

/// What an operation is to the scheduler besides its instructions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Instructions on its operands.
    Plain,
    /// Raw instructions, not looked into.
    Raw,
    /// `table`: the operands, the entries of table `t` bottom to top, stay where they are placed, pinned, until
    /// its last read. No instructions.
    Pin(u32),
    /// A read of table `t`: the instructions compute the index from the operands; `<k> OP_ADD OP_PICK` follows,
    /// with `k` the items between the index and the table where it runs.
    Read(u32),
    /// Raw instructions that read table `t`: reading `r` of the program, its code for `k`, the items between the
    /// table's entry 0 and the deepest operand where it runs (above entry 0 for one without operands).
    RawRead(u32, u32),
    /// A copy, by `<depth> OP_PICK`, of an item at the bottom of the stack that the search leaves out
    /// ([`Compact::pinned`]): `u32` items of the stack lie between it and the bottom of the searched stack.
    Fetch(u32),
}

/// An operation, with values as indices: `u8` for the search, `u32` for the [`Wide`] form.
#[derive(Clone)]
pub(crate) struct Line<I = u8> {
    pub(crate) code: Vec<u8>,
    /// What the search counts for it in varops: 300 for each instruction, and for one that runs wherever its
    /// value is wanted the writing of that value.
    pub(crate) varops: u64,
    pub(crate) instructions: u64,
    pub(crate) operands: Vec<I>,
    /// The hints it takes off the top of the altstack, the first on top: raw code only.
    pub(crate) hints: Vec<I>,
    pub(crate) results: Vec<I>,
    /// The orders (bottom to top) of the operands that give the same results, the written one first.
    pub(crate) arrangements: Vec<Vec<I>>,
    /// The copies of each value it removes: its operands less the ones it leaves.
    pub(crate) consumes: Vec<(I, I)>,
    /// Runs wherever its value is wanted, not once.
    pub(crate) repeatable: bool,
    pub(crate) kind: Kind,
}

impl Kind {
    /// The table that a read of one, or raw instructions that read one, read.
    pub(crate) fn reads(self) -> Option<u32> {
        match self {
            Kind::Read(t) | Kind::RawRead(t, _) => Some(t),
            _ => None,
        }
    }
}

impl<I> Line<I> {
    /// Whether it is raw code that takes hints off the altstack.
    pub(crate) fn takes(&self) -> bool {
        !self.hints.is_empty()
    }
}

impl Line<u32> {
    /// The line with the indices of the search, which the caller has checked to fit.
    fn narrow(&self) -> Line {
        let narrow = |items: &[u32]| items.iter().map(|&v| v as u8).collect::<Vec<u8>>();
        Line {
            code: self.code.clone(),
            varops: self.varops,
            instructions: self.instructions,
            operands: narrow(&self.operands),
            hints: narrow(&self.hints),
            results: narrow(&self.results),
            arrangements: self.arrangements.iter().map(|a| narrow(a)).collect(),
            consumes: self.consumes.iter().map(|&(v, k)| (v as u8, k as u8)).collect(),
            repeatable: self.repeatable,
            kind: self.kind,
        }
    }

    /// The line with each value `v` as `to(v)`.
    pub(crate) fn renumber(&self, to: impl Fn(u32) -> u32) -> Line<u32> {
        let renumber = |items: &[u32]| items.iter().map(|&v| to(v)).collect::<Vec<u32>>();
        Line {
            code: self.code.clone(),
            varops: self.varops,
            instructions: self.instructions,
            operands: renumber(&self.operands),
            hints: renumber(&self.hints),
            results: renumber(&self.results),
            arrangements: self.arrangements.iter().map(|a| renumber(a)).collect(),
            consumes: self.consumes.iter().map(|&(v, k)| (to(v), k)).collect(),
            repeatable: self.repeatable,
            kind: self.kind,
        }
    }
}

/// What [`schedule`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scheduled {
    pub script: Vec<u8>,
    /// The size of the schedule that runs the operations as written, fetching each operand with `OP_PICK` or
    /// `OP_ROLL`.
    pub plain_bytes: usize,
    /// Each beam width with the size it found, if any below `plain_bytes`.
    pub tried: Vec<(usize, Option<usize>)>,
    /// The varops of the copies, moves and pushes the script runs, by BIP 440 with the most bytes of each value
    /// (32 where nothing bounds its length). The other operations cost the same in every schedule.
    pub varops: u64,
    /// The hints in the order the script reads them, the first on top of the altstack: empty for a program
    /// without hints. [`hint_prologue`](Self::hint_prologue) puts them there.
    pub hints: Vec<String>,
    /// The most items on both stacks together at any point of the script, the inputs and the hints (waiting on
    /// the altstack) included: after every instruction of the operations, raw instructions included, as their
    /// opcodes take and leave items (both sides of a branch counted, the higher), and after every copy, move
    /// and push. Where an opcode's effect is not known (`OP_TX`), the operation counts as its operands before and
    /// its results after.
    pub peak_items: usize,
}

/// Limits a schedule should keep to. [`Limits::default`] has none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Limits {
    /// The most items on both stacks together ([`Scheduled::peak_items`]): of the schedules the greedy scheduler
    /// and the windows compute, one that keeps to it is preferred; if none does, the one with the fewest items
    /// is returned, and `peak_items` says by how much it is over.
    pub max_items: Option<usize>,
}

impl Scheduled {
    /// The code that puts the hints on the altstack at the start of a leaf: one `OP_TOALTSTACK` for each. The
    /// witness ends with the hints in the order [`hints`](Self::hints) lists them, the first one read deepest,
    /// so that it ends up on top of the altstack; altstack inputs the program declares go there before.
    ///
    /// Where `n` inputs of the program's stack lie above the hints at the start (the witness ends with the hints,
    /// then those inputs), the prologue has to pass them, bringing up the top hint from below the inputs before
    /// each `OP_TOALTSTACK`: for `n` = 0 one byte a hint (this function's prologue), for `n` = 1
    /// `OP_SWAP OP_TOALTSTACK`, 2 bytes a hint, for `n` = 2 `OP_ROT OP_TOALTSTACK`, 2 bytes, and for `n` from 3
    /// to 16 `<n> OP_ROLL OP_TOALTSTACK`, 3 bytes. `peak_items` is the same for any of them: the items only
    /// change stacks.
    pub fn hint_prologue(&self) -> Vec<u8> {
        vec![OP_TOALTSTACK; self.hints.len()]
    }

    /// The script's instructions on one line, as a program writes them.
    pub fn text(&self) -> String {
        text(&self.script)
    }
}

/// Whether `code` only pushes numbers or data.
fn pushes_only(code: &[u8]) -> bool {
    decode(code).is_ok_and(|d| {
        d.main.iter().all(|(t, _)| match t {
            Token::Op(instruction) => {
                matches!(
                    Opcode::from_u8(instruction[0]).class(),
                    Class::PushBytes(_) | Class::PushData(_) | Class::PushNum(_)
                )
            }
            _ => false,
        })
    })
}

/// The bytes written in `hex`.
fn unhex(hex: &str) -> Option<Vec<u8>> {
    let hex = hex.trim();
    if hex.len() % 2 != 0 || !hex.is_ascii() {
        return None;
    }
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok()).collect()
}

fn text(script: &[u8]) -> String {
    let d = decode(script).expect("scheduled scripts decode");
    let words = d.main.iter().map(|&(t, _)| match t {
        Token::Op(instruction) => instruction_text(instruction, true),
        Token::Call(k) => format!("call{k}"),
    });
    words.collect::<Vec<_>>().join(" ")
}

impl Program {
    /// Reads a program. Fails, with the line, on what cannot be scheduled.
    pub fn parse(text: &str) -> Result<Program, String> {
        Parser::default().parse(text)
    }

    /// The number of operations.
    pub fn operations(&self) -> usize {
        self.operations
    }

    /// The program with indices of any size, or why it cannot be scheduled.
    pub(crate) fn wide(&self) -> Result<&Wide, String> {
        self.wide.as_deref().ok_or_else(|| self.unschedulable.clone().unwrap_or_default())
    }

    /// Whether the search of [`schedule`] takes the program whole: at most 128 operations and 250 values, without
    /// branches. [`schedule`] and [`schedule_greedy`](crate::schedule_greedy) take any program
    /// without branches.
    pub fn searchable(&self) -> bool {
        self.compact.is_some()
    }

    /// The hints the program declares, in the order declared: inputs whose place on the altstack the scheduler
    /// chooses.
    pub fn hints(&self) -> &[String] {
        &self.hints
    }

    /// The program with its hints placed: on the altstack above its altstack inputs, `order[0]` on top, so that
    /// they are read in that order. Every hint comes once in `order`. [`verify`](Self::verify) and
    /// [`trace`](Self::trace) take only a program whose hints are placed.
    pub fn with_hints(&self, order: &[&str]) -> Result<Program, String> {
        let at = |name: &str| self.hints.iter().position(|h| h == name);
        let mut seen = vec![false; self.hints.len()];
        for name in order {
            let k = at(name).ok_or(format!("{name} is not a hint of the program"))?;
            if std::mem::replace(&mut seen[k], true) {
                return Err(format!("the hint {name} is placed twice"));
            }
        }
        if let Some(k) = seen.iter().position(|s| !s) {
            return Err(format!("the hint {} is not placed", self.hints[k]));
        }
        // the hints raw code takes lie next to each other, the first on top
        for taken in &self.taken {
            let at: Vec<usize> =
                taken.iter().map(|h| order.iter().position(|o| o == h).expect("every hint is placed")).collect();
            if at.windows(2).any(|w| w[1] != w[0] + 1) {
                return Err(format!(
                    "the hints {} are taken by one raw operation: place them next to each other, in that order",
                    taken.join(" ")
                ));
            }
        }
        let mut placed = self.clone();
        let ks: Vec<usize> = order.iter().rev().map(|name| at(name).expect("checked")).collect();
        placed.before.1.truncate(self.alt_inputs);
        placed.before.1.extend(ks.iter().map(|&k| self.hint_terms[k]));
        if let Some(wide) = placed.wide.as_deref_mut() {
            let values: Vec<u32> = wide.input.1[self.alt_inputs..].to_vec();
            let by_hint: Vec<u32> = match &self.placed {
                // the values of the hints, in the order declared
                None => values,
                Some(before) => {
                    let mut by_hint = vec![0; values.len()];
                    for (name, &v) in before.iter().rev().zip(&values) {
                        by_hint[at(name).expect("a hint")] = v;
                    }
                    by_hint
                }
            };
            wide.input.1.truncate(self.alt_inputs);
            wide.input.1.extend(ks.iter().map(|&k| by_hint[k]));
            wide.hints.clear();
            placed.compact = Compact::of(wide).filter(|_| self.tables.is_empty()).map(Box::new);
        }
        placed.placed = Some(order.iter().map(|n| n.to_string()).collect());
        Ok(placed)
    }

    /// The hints in the order the program reads them, once placed; empty for a program without hints.
    pub(crate) fn queue(&self) -> &[String] {
        self.placed.as_deref().unwrap_or_default()
    }

    /// Whether the program has hints that are not placed yet.
    pub(crate) fn unplaced(&self) -> bool {
        !self.hints.is_empty() && self.placed.is_none()
    }

    fn placed_or_err(&self) -> Result<(), String> {
        match self.unplaced() {
            true => Err("the program has hints: place them first (`Program::with_hints`, `--hints`)".into()),
            false => Ok(()),
        }
    }

    /// Every name with the size of its value in words (`32 bytes`, `a number below 256`), in the order the
    /// program names them. A size holds in every run that passes, if the inputs have the sizes declared for them.
    pub fn sizes(&self) -> &[(String, String)] {
        &self.sizes
    }

    /// The sizes declared for inputs (`leaf:116`) that are taken as given: no rule of the program establishes
    /// them, so whoever provides the input must.
    pub fn given(&self) -> &[String] {
        &self.given
    }

    /// Checks that `script`, run on the program's inputs, leaves exactly its outputs and applies exactly the
    /// opcodes its operations apply, to the same operands. A script with macros is unrolled first. Concatenations
    /// may be grouped differently: every `OP_CAT` of the one must be part of an `OP_CAT` of the other.
    ///
    /// A raw operation is taken where the script holds its code with its operands on top in order (for one that
    /// reads a table, its code for where the table lies); where the script fails, it is run again taking any raw
    /// instructions on whatever is on top, for a message that shows them.
    pub fn verify(&self, script: &[u8]) -> Result<(), String> {
        match self.check(script, false) {
            Err(_) if !self.raws.ops.is_empty() && self.search(script) => Ok(()),
            Err(e) if !self.raws.is_empty() => Err(self.check(script, true).err().unwrap_or(e)),
            checked => checked,
        }
    }

    /// Whether `script` passes read another way where code of the program looks like raw code: see
    /// [`Machine::search_script`].
    fn search(&self, script: &[u8]) -> bool {
        /// The steps back the search may take.
        const BUDGET: usize = 10_000;
        if self.placed_or_err().is_err() {
            return false;
        }
        let Ok(d) = decode(script) else { return false };
        let script = d.unroll();
        let mut terms = self.terms.clone();
        let mut m = Machine::new(&mut terms, self.before.0.clone(), self.before.1.clone());
        m.raws = Some(self.raws.clone());
        m.tables = !self.tables.is_empty();
        let accept = |m: &Machine| (m.stack.clone(), m.alt.clone()) == self.after && self.same(&m.applied);
        m.search_script(&script, &self.applications, accept, BUDGET)
    }

    /// Whether `applied`, what a script applies, is what the program applies, as [`verify`](Self::verify) compares
    /// them.
    fn same(&self, applied: &BTreeSet<Application>) -> bool {
        let applied = settle(applied.clone());
        let within = |a: &Application, others: &BTreeSet<Application>| {
            let part_of = |b: &Application| b.0 == OP_CAT && b.2 == a.2 && b.1.windows(a.1.len()).any(|w| w == a.1);
            others.contains(a) || (a.0 == OP_CAT && others.iter().any(part_of))
        };
        self.applications.iter().all(|a| within(a, &applied)) && applied.iter().all(|a| within(a, &self.applications))
    }

    fn check(&self, script: &[u8], any_raw: bool) -> Result<(), String> {
        self.placed_or_err()?;
        let script = decode(script).map_err(|e| e.to_string())?.unroll();
        let mut terms = self.terms.clone();
        let mut m = Machine::new(&mut terms, self.before.0.clone(), self.before.1.clone());
        m.raws = Some(self.raws.clone());
        m.any_raw = any_raw;
        m.tables = !self.tables.is_empty();
        m.run_script(&script, |_, _| {})?;
        let (stack, alt, applied) = (m.stack, m.alt, settle(m.applied));
        let show = |items: &[TermId]| items.iter().map(|&t| terms.show(t, &self.names)).collect::<Vec<_>>().join(" ");
        for (what, got, want) in [("stack", &stack, &self.after.0), ("altstack", &alt, &self.after.1)] {
            if got != want {
                return Err(format!("the script leaves the {what} [{}], not [{}]", show(got), show(want)));
            }
        }
        let application = |(op, args, guard): &Application| {
            let mut name = String::new();
            let args = terms.applied(*op, args, &mut name);
            let args: Vec<String> = args.iter().map(|&a| terms.show(a, &self.names)).collect();
            let side = |&(c, side): &(TermId, bool)| {
                format!(" {} {}", if side { "where" } else { "unless" }, terms.show(c, &self.names))
            };
            let conditions: String = guard.iter().map(side).collect();
            format!("{name}({}){conditions}", args.join(", "))
        };
        // a concatenation fails only when it is too long, so not if one it is part of succeeds
        let within = |a: &Application, others: &BTreeSet<Application>| {
            let part_of = |b: &Application| b.0 == OP_CAT && b.2 == a.2 && b.1.windows(a.1.len()).any(|w| w == a.1);
            others.contains(a) || (a.0 == OP_CAT && others.iter().any(part_of))
        };
        if let Some(a) = self.applications.iter().find(|a| !within(a, &applied)) {
            // the same under other conditions
            return Err(match applied.iter().find(|b| (b.0, &b.1) == (a.0, &a.1)) {
                Some(b) if b.2.is_empty() => {
                    format!("the script computes {} always, the program {}", application(b), application(a))
                }
                Some(b) => format!("the script computes {}, the program {}", application(b), application(a)),
                None => format!("the script never computes {}", application(a)),
            });
        }
        if let Some(a) = applied.iter().find(|a| !within(a, &self.applications)) {
            return Err(format!("the script computes {}, which the program does not", application(a)));
        }
        Ok(())
    }
}

impl Program {
    /// A listing of `script` run on the program's inputs: the stack before, then each instruction with the stack
    /// after it, bottom to top and with the altstack after `|`. Values have the names the program gives them;
    /// what it does not name is written out, as `SHA256(b)`. Stops with the error if the script cannot be run.
    pub fn trace(&self, script: &[u8]) -> Result<String, String> {
        self.placed_or_err()?;
        let script = decode(script).map_err(|e| e.to_string())?.unroll();
        let mut terms = self.terms.clone();
        let mut m = Machine::new(&mut terms, self.before.0.clone(), self.before.1.clone());
        m.raws = Some(self.raws.clone());
        m.any_raw = true;
        m.tables = !self.tables.is_empty();
        let stacks = |m: &Machine| {
            let show =
                |items: &[TermId]| items.iter().map(|&t| m.terms.show(t, &self.names)).collect::<Vec<_>>().join(" ");
            let alt = if m.alt.is_empty() { String::new() } else { format!(" | {}", show(&m.alt)) };
            show(&m.stack) + &alt
        };
        let mut rows = vec![(String::new(), stacks(&m))];
        // raw instructions come as one
        m.run_script(&script, |m, code| rows.push((listed(code), stacks(m))))?;
        let width = rows.iter().map(|r| r.0.len()).max().unwrap_or(0);
        Ok(rows.iter().map(|(i, s)| format!("{i:width$}  {s}\n")).collect())
    }
}

#[derive(Default)]
pub(crate) struct Parser {
    terms: Terms,
    env: HashMap<String, TermId>,
    input: Option<(Vec<TermId>, Vec<TermId>)>,
    output: Option<(Vec<String>, Vec<String>, usize)>,
    lines: Vec<Parsed>,
    applications: BTreeSet<Application>,
    /// The values a `drop` line names: results that may go unused.
    dropped: Vec<TermId>,
    /// The branches the next line is inside of.
    guard: Guard,
    open: Vec<Branch>,
    /// The branch that just ended, for the lines that merge its values.
    closed: Option<Branch>,
    /// The conditions and the values that were merged: they are used.
    read: Vec<TermId>,
    /// The merged values, each with its name and line: they must be used too.
    merged: Vec<(TermId, String, usize)>,
    /// Every name with its value, in the order they were given, for messages.
    named: Vec<(String, TermId)>,
    branches: bool,
    raws: Raws,
    /// The sizes the program declares.
    declared: Vec<Declared>,
    /// Those of `out`, whose names are looked up at the end.
    declared_out: Vec<(String, String)>,
    /// The line of each opcode applied, by opcode and operands.
    applied_at: HashMap<(u8, Vec<TermId>), usize>,
    /// The hints, with the line of each.
    hints: Vec<(String, TermId, usize)>,
    /// The tables, each with its entries, entry 0 first.
    tables: Vec<(String, Vec<TermId>)>,
    /// What each line number stands for in messages, where it is not a line of text: the calls of a
    /// [`ProgramBuilder`](crate::ProgramBuilder).
    pub(crate) labels: Vec<String>,
}

/// A size declared for a value: `name:size`.
struct Declared {
    name: String,
    term: TermId,
    /// As written.
    text: String,
    size: Size,
    line: usize,
    /// Taken as given, not checked: the size of an input, or of what raw instructions or `OP_TX` leave.
    given: bool,
}

/// `names` without the sizes declared in it, and those: each name with its size as written.
fn sized(names: &str) -> (String, Vec<(String, String)>) {
    let (mut plain, mut sizes) = (Vec::new(), Vec::new());
    for word in names.split_whitespace() {
        match word.split_once(':') {
            Some((name, size)) if word != "|" => {
                plain.push(name);
                sizes.push((name.to_string(), size.to_string()));
            }
            _ => plain.push(word),
        }
    }
    (plain.join(" "), sizes)
}

/// An `if` of a program: its condition, the names before it and, once `else` came, the names of its first side.
struct Branch {
    cond: TermId,
    outer: HashMap<String, TermId>,
    then: Option<HashMap<String, TermId>>,
    /// After `end`: the names of the second side.
    other: HashMap<String, TermId>,
}

/// An operation as read: its terms, its line in the text, and the operand orders that compute the same.
struct Parsed {
    operands: Vec<TermId>,
    /// The hints raw code takes off the altstack, the first on top.
    hints: Vec<TermId>,
    results: Vec<TermId>,
    code: Vec<u8>,
    number: usize,
    orders: Vec<Vec<usize>>,
    kind: Kind,
}

/// The name of a number or `0x…` written as an operand: `_240`, `_x0102`.
pub(crate) fn literal_name(word: &str) -> String {
    format!("_{}", word.strip_prefix('0').filter(|r| r.starts_with('x')).unwrap_or(word))
}

pub(crate) fn name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '\'')
}

/// The names of `stack | altstack`.
fn layout(text: &str) -> Result<(Vec<String>, Vec<String>), String> {
    let mut sides = text.splitn(2, '|').map(|s| s.split_whitespace().map(str::to_string).collect::<Vec<_>>());
    let (stack, alt) = (sides.next().unwrap_or_default(), sides.next().unwrap_or_default());
    match stack.iter().chain(&alt).find(|n| !name_ok(n)) {
        Some(bad) => Err(format!("{bad} is not a name")),
        None => Ok((stack, alt)),
    }
}

impl Parser {
    fn parse(mut self, text: &str) -> Result<Program, String> {
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or_default().trim();
            if !line.is_empty() {
                self.line(line, i + 1).map_err(|e| format!("line {}: {e}", i + 1))?;
            }
        }
        self.finish()
    }

    fn line(&mut self, line: &str, number: usize) -> Result<(), String> {
        let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        if !line.contains('=') && matches!(word.trim_end_matches(':'), "in" | "out") {
            let (rest, sizes) = sized(rest);
            let (stack, alt) = layout(&rest)?;
            if word.starts_with("out") {
                if self.output.replace((stack, alt, number)).is_some() {
                    return Err("a second `out`".into());
                }
                self.declared_out = sizes;
                return Ok(());
            }
            if self.input.is_some() || !self.lines.is_empty() {
                return Err("`in` comes once, before the operations".into());
            }
            return self.inputs(stack, alt, sizes, number);
        }
        if word == "hint" && !line.contains('=') {
            self.closed = None;
            let (rest, sizes) = sized(rest);
            let (names, alt) = layout(&rest)?;
            if !alt.is_empty() || names.is_empty() {
                return Err("expected `hint name name:size …`".into());
            }
            return self.hint(names, sizes, number);
        }
        // `table T = entries`: one name before the `=`, no instructions after it
        let declared = rest.split_once('=').filter(|(n, v)| n.split_whitespace().count() == 1 && !v.contains(':'));
        if let (true, Some((name, values))) = (word == "table", declared) {
            self.closed = None;
            let names = self.literals(values, number)?;
            let entries =
                names.split_whitespace().map(|n| self.env.get(n).copied().ok_or(format!("{n} is not defined")));
            let entries = entries.collect::<Result<Vec<_>, _>>()?;
            return self.table(name.trim(), entries, number);
        }
        if word == "raw-reading" {
            return Err("a raw operation that reads a table has no text form: record it with \
                        `ProgramBuilder::apply_raw_reading`"
                .into());
        }
        if word == "raw" && rest.contains('=') {
            self.closed = None;
            return self.raw(rest, number);
        }
        if !line.contains('=') && matches!(word, "if" | "else" | "end") {
            self.closed = None;
            return self.branch(word, rest.trim(), number);
        }
        if let Some((result, sides)) = line.split_once('=').filter(|(_, s)| s.contains(" else ") && !s.contains(':')) {
            return self.merge(result.trim(), sides, number);
        }
        self.closed = None;
        if !self.open.is_empty() && !line.contains('=') && matches!(word, "in" | "out") {
            return Err(format!("`{word}` inside a branch"));
        }
        if word == "drop" && !line.contains('=') {
            for n in rest.split_whitespace() {
                self.dropped.push(self.env.get(n).copied().ok_or(format!("{n} is not defined"))?);
            }
            return Ok(());
        }
        let (results, rest) = line.split_once('=').ok_or("expected `results = operands : instructions`")?;
        let (results, sizes) = sized(results);
        let (results, none) = layout(&results)?;
        let Some((operands, tokens)) = rest.split_once(':') else {
            // `a = b`: another name for a value
            let values = rest.split_whitespace().map(|n| self.env.get(n).copied().ok_or(format!("{n} is not defined")));
            let values = values.collect::<Result<Vec<_>, _>>()?;
            if values.len() != results.len() || values.is_empty() || !none.is_empty() {
                return Err("expected `results = operands : instructions`, or `name = value`".into());
            }
            return self.alias(&results, sizes, &values, number);
        };
        let (names, none2) = layout(&self.literals(operands, number)?)?;
        if !none.is_empty() || !none2.is_empty() {
            return Err("operations take from and leave on the stack, not the altstack".into());
        }
        let table = names.first().and_then(|n| self.tables.iter().position(|t| &t.0 == n));
        let rest = &names[usize::from(table.is_some())..];
        if let Some(n) = rest.iter().find(|n| self.tables.iter().any(|t| &t.0 == *n)) {
            return Err(format!("{n} is a table: a read names it as its first operand"));
        }
        let operands = rest.iter().map(|n| self.env.get(n).copied().ok_or(format!("{n} is not defined")));
        let operands = operands.collect::<Result<Vec<_>, _>>()?;
        match table {
            Some(t) => self.read(&results, sizes, t, operands, assemble(tokens)?, number),
            None => self.operation(&results, sizes, operands, assemble(tokens)?, number),
        }
    }

    /// `table T = v0 v1 …`: the values, entry 0 first, kept next to each other on the stack, entry 0 nearest the
    /// top, until the last read of the table.
    pub(crate) fn table(&mut self, name: &str, entries: Vec<TermId>, number: usize) -> Result<(), String> {
        if !name_ok(name) {
            return Err(format!("{name} is not a name"));
        }
        if self.env.contains_key(name) || self.tables.iter().any(|t| t.0 == name) {
            return Err(format!("{name} already names a value or a table"));
        }
        if entries.is_empty() || entries.len() > MAX_TABLE {
            return Err(format!("a table has 1 to {MAX_TABLE} entries"));
        }
        // a computed OP_PICK is read as a read of a table once there are tables: none may come before
        if self.tables.is_empty() && self.applications.iter().any(|a| a.0 == OP_PICK) {
            return Err(
                "an operation with a computed OP_PICK comes before the first table: declare tables first".into()
            );
        }
        let t = self.tables.len() as u32;
        self.tables.push((name.to_string(), entries.clone()));
        let layout: Vec<TermId> = entries.into_iter().rev().collect();
        let orders = vec![(0..layout.len()).collect()];
        // no results: the entries stay where they are, and come back as ordinary items after the last read
        self.lines.push(Parsed {
            operands: layout,
            hints: Vec::new(),
            results: Vec::new(),
            code: Vec::new(),
            number,
            orders,
            kind: Kind::Pin(t),
        });
        Ok(())
    }

    /// `x = T operands : instructions PICK`: entry `i` of table `t`, with `i` what the instructions before the
    /// `OP_PICK` compute from the operands. The script must establish a bound on `i` below the table's length.
    pub(crate) fn read(
        &mut self,
        results: &[String],
        sizes: Vec<(String, String)>,
        t: usize,
        operands: Vec<TermId>,
        code: Vec<u8>,
        number: usize,
    ) -> Result<(), String> {
        if results.len() != 1 {
            return Err(format!("a read of {} leaves one value", self.tables[t].0));
        }
        let (x, before, applied) = self.read_value(t, &operands, &code)?;
        self.bind(&results[0], x)?;
        for (name, size) in sizes {
            self.declare(&name, &size, number, false)?;
        }
        for a in &applied {
            self.applied_at.entry((a.0, a.1.clone())).or_insert(number);
        }
        if applied.is_subset(&self.applications) && self.lines.iter().any(|l| l.results.contains(&x)) {
            return Ok(());
        }
        self.applications.extend(applied);
        let orders = vec![(0..operands.len()).collect()];
        self.lines.push(Parsed {
            operands,
            hints: Vec::new(),
            results: vec![x],
            code: before,
            number,
            orders,
            kind: Kind::Read(t as u32),
        });
        Ok(())
    }

    /// What a read of table `t` with `code` on `operands` gives, once checked: the value, the instructions
    /// before its `OP_PICK`, and what it applies.
    pub(crate) fn read_value(
        &mut self,
        t: usize,
        operands: &[TermId],
        code: &[u8],
    ) -> Result<(TermId, Vec<u8>, BTreeSet<Application>), String> {
        let (name, entries) = self.tables[t].clone();
        let last =
            decode(code).ok().and_then(|d| d.main.last().map(|&(t, at)| (matches!(t, Token::Op([OP_PICK])), at)));
        let Some((true, at)) = last else {
            return Err(format!("a read of {name} ends with PICK"));
        };
        let before = code[..at].to_vec();
        let (left, _) =
            self.run(&before, operands.to_vec()).map_err(|e| format!("the index of a read of {name}: {e}"))?;
        let [index] = left[..] else {
            return Err(format!("the instructions before PICK leave {} items, not the index alone", left.len()));
        };
        let len = entries.len() as u64;
        let bounded = format!("end the index with `{} AND` or `{} MIN`, or `{len} MOD`", len - 1, len - 1);
        if matches!(self.terms.get(index), Term::Const(_)) {
            return Err(format!("a read of {name} at a constant index: name the entry instead"));
        }
        match self.terms.bound(index) {
            None => {
                return Err(format!(
                    "the index of a read of {name} has no bound that the script establishes: {bounded}"
                ))
            }
            Some(b) if b >= len => {
                return Err(format!("the index of a read of {name} may be {b}, past its {len} entries: {bounded}"))
            }
            Some(_) => {}
        }
        let stack: Vec<TermId> = entries.iter().rev().chain(operands).copied().collect();
        let (left, applied) = self.run(code, stack)?;
        Ok((left[left.len() - 1], before, applied))
    }

    /// `in`: the inputs on the stack and the altstack, bottom to top, and the sizes declared for them. A name
    /// that comes twice is one value, there twice.
    pub(crate) fn inputs(
        &mut self,
        stack: Vec<String>,
        alt: Vec<String>,
        sizes: Vec<(String, String)>,
        number: usize,
    ) -> Result<(), String> {
        if let Some(n) = stack.iter().chain(&alt).find(|n| self.hints.iter().any(|h| &h.0 == *n)) {
            return Err(format!("{n} is a hint, not an input"));
        }
        let mut side = |names: Vec<String>| {
            let terms = names.into_iter().map(|n| {
                let t = self.terms.intern(Term::Input(n.clone()));
                self.named.push((n.clone(), t));
                self.env.insert(n, t);
                t
            });
            terms.collect::<Vec<_>>()
        };
        let sides = (side(stack), side(alt));
        self.input = Some(sides);
        for (name, size) in sizes {
            self.declare(&name, &size, number, true)?;
        }
        Ok(())
    }

    /// `hint q r:32`: inputs whose place on the altstack the scheduler chooses, with sizes taken as given.
    pub(crate) fn hint(
        &mut self,
        names: Vec<String>,
        sizes: Vec<(String, String)>,
        number: usize,
    ) -> Result<(), String> {
        for name in names {
            if self.env.contains_key(&name) {
                return Err(format!("{name} already names a value: a hint is a value of its own"));
            }
            let t = self.terms.intern(Term::Input(name.clone()));
            self.named.push((name.clone(), t));
            self.env.insert(name.clone(), t);
            self.hints.push((name, t, number));
        }
        for (name, size) in sizes {
            self.declare(&name, &size, number, true)?;
        }
        Ok(())
    }

    /// `a b = c d`: other names for values, with the sizes declared for them, which are checked.
    pub(crate) fn alias(
        &mut self,
        names: &[String],
        sizes: Vec<(String, String)>,
        values: &[TermId],
        number: usize,
    ) -> Result<(), String> {
        for (name, &t) in names.iter().zip(values) {
            self.bind(name, t)?;
        }
        for (name, size) in sizes {
            self.declare(&name, &size, number, false)?;
        }
        Ok(())
    }

    /// `results = operands : instructions`, with the operands as values and the instructions as code.
    pub(crate) fn operation(
        &mut self,
        results: &[String],
        sizes: Vec<(String, String)>,
        operands: Vec<TermId>,
        code: Vec<u8>,
        number: usize,
    ) -> Result<(), String> {
        if code.is_empty() {
            return Err("no instructions".into());
        }
        let (left, applied) = self.run(&code, operands.clone())?;
        if left.len() != results.len() {
            return Err(format!("the instructions leave {} items, but {} are named", left.len(), results.len()));
        }
        if applied.is_empty() && left.iter().all(|t| operands.contains(t)) {
            return Err("the instructions only move their operands".into());
        }
        for (name, &t) in results.iter().zip(&left) {
            self.bind(name, t)?;
        }
        // the size of what `OP_TX` leaves is not known here: it is taken as declared
        for (name, size) in sizes {
            let given = matches!(self.env.get(&name).map(|&t| self.terms.get(t)), Some(Term::App { op: 0xbf, .. }));
            self.declare(&name, &size, number, given)?;
        }
        for a in &applied {
            self.applied_at.entry((a.0, a.1.clone())).or_insert(number);
        }
        // an operation that computes nothing new only gives values more names
        let known = |t: &TermId| {
            self.input.iter().any(|(s, a)| s.contains(t) || a.contains(t))
                || self.lines.iter().any(|l| l.results.contains(t))
        };
        if applied.is_subset(&self.applications) && left.iter().all(known) {
            return Ok(());
        }
        // the operand orders that compute the same
        let mut orders = vec![(0..operands.len()).collect::<Vec<_>>()];
        if (2..=4).contains(&operands.len()) {
            for order in permutations(operands.len()).into_iter().skip(1) {
                let arranged = order.iter().map(|&i| operands[i]).collect();
                if self.run(&code, arranged).is_ok_and(|r| r == (left.clone(), applied.clone())) {
                    orders.push(order);
                }
            }
        }
        self.applications.extend(applied);
        let hints = Vec::new();
        self.lines.push(Parsed { operands, hints, results: left, code, number, orders, kind: Kind::Plain });
        Ok(())
    }

    /// The operands with each number and `0x…` among them replaced by a name for it: `240` is the value of
    /// `_240 = : 240`, and `0x0102` that of `_x0102`.
    fn literals(&mut self, operands: &str, number: usize) -> Result<String, String> {
        let mut names = Vec::new();
        for word in operands.split_whitespace() {
            if !word.starts_with(|c: char| c.is_ascii_digit()) {
                names.push(word.to_string());
                continue;
            }
            let name = literal_name(word);
            if !self.env.contains_key(&name) {
                self.line(&format!("{name} = : {word}"), number)?;
            }
            names.push(name);
        }
        Ok(names.join(" "))
    }

    /// Gives the value of `from` the name `to` instead, everywhere it was given: for a name that the program did
    /// not choose.
    pub(crate) fn rename(&mut self, from: &str, to: &str) {
        let t = self.env.remove(from).expect("a name of the program");
        self.env.insert(to.to_string(), t);
        for (name, _) in self.named.iter_mut().filter(|(name, _)| name == from) {
            *name = to.to_string();
        }
        for d in self.declared.iter_mut().filter(|d| d.name == from) {
            d.name = to.to_string();
        }
    }

    /// Values that are meant to go unused: `drop`.
    pub(crate) fn unused(&mut self, values: &[TermId]) {
        self.dropped.extend(values);
    }

    /// `out`: the names on the stack and the altstack at the end, looked up when the program is finished.
    pub(crate) fn outputs(&mut self, stack: Vec<String>, alt: Vec<String>, number: usize) {
        self.output = Some((stack, alt, number));
    }

    /// The value a name has, if any.
    pub(crate) fn value_of(&self, name: &str) -> Option<TermId> {
        self.env.get(name).copied()
    }

    fn bind(&mut self, name: &str, t: TermId) -> Result<(), String> {
        if self.env.insert(name.to_string(), t).is_some_and(|before| before != t) {
            return Err(format!("{name} already names another value"));
        }
        self.named.push((name.to_string(), t));
        Ok(())
    }

    /// `name:size`: the value has this size, which is checked unless it is `given`.
    fn declare(&mut self, name: &str, size: &str, line: usize, given: bool) -> Result<(), String> {
        let term = self.env.get(name).copied().ok_or(format!("{name} is not defined"))?;
        let declared = Declared { name: name.into(), term, text: size.into(), size: Size::parse(size)?, line, given };
        self.declared.push(declared);
        Ok(())
    }

    /// `raw results = operands : instructions`: instructions that are not run on terms. They are taken to compute
    /// the results from the operands, whatever they hold. `hex:…` in place of the instructions gives their bytes.
    /// `raw results = operands | h1 h2 : instructions` also takes the hints `h1 h2` off the top of the altstack,
    /// `h1` on top.
    fn raw(&mut self, line: &str, number: usize) -> Result<(), String> {
        let expected = "expected `raw results = operands : instructions`";
        let (results, rest) = line.split_once('=').ok_or(expected)?;
        let (operands, tokens) = rest.split_once(':').ok_or(expected)?;
        let (results, sizes) = sized(results);
        let ((results, none), (names, hints)) = (layout(&results)?, layout(&self.literals(operands, number)?)?);
        if !none.is_empty() {
            return Err("operations leave their results on the stack, not the altstack".into());
        }
        let operands = names.iter().map(|n| self.env.get(n).copied().ok_or(format!("{n} is not defined")));
        let operands = operands.collect::<Result<Vec<_>, _>>()?;
        let hints = hints.iter().map(|n| self.env.get(n).copied().ok_or(format!("{n} is not defined")));
        let hints = hints.collect::<Result<Vec<_>, _>>()?;
        let code = match tokens.trim().strip_prefix("hex:") {
            Some(hex) => unhex(hex).ok_or("expected the bytes in hex after `hex:`")?,
            None => assemble(tokens)?,
        };
        self.raw_op(&results, sizes, operands, hints, code, number)
    }

    /// What a raw operation of `code` on `operands` and `hints` leaves, `results` values: one function of the
    /// code, the operands and the hints each, or for code that only pushes and takes nothing, what it pushes.
    pub(crate) fn raw_values(
        &mut self,
        code: &[u8],
        operands: &[TermId],
        hints: &[TermId],
        results: usize,
    ) -> Result<Vec<TermId>, String> {
        first_instruction(code)?;
        if results > u8::MAX as usize {
            return Err("too many results".into());
        }
        if operands.is_empty() && hints.is_empty() && pushes_only(code) {
            let (left, _) = self.run(code, Vec::new())?;
            if left.len() != results {
                return Err(format!("the instructions leave {} items, but {results} are named", left.len()));
            }
            return Ok(left);
        }
        let args = self.raw_args(code, operands, hints);
        Ok((0..results as u8).map(|out| self.terms.intern(Term::App { op: RAW, args: args.clone(), out })).collect())
    }

    /// What a raw operation applies: its code, its operands, and its hints as one item if it has any.
    fn raw_args(&mut self, code: &[u8], operands: &[TermId], hints: &[TermId]) -> Vec<TermId> {
        let mut args = [vec![self.terms.intern(Term::Const(code.to_vec()))], operands.to_vec()].concat();
        if !hints.is_empty() {
            args.push(self.terms.intern(Term::Items(hints.to_vec())));
        }
        args
    }

    /// Checks the hints of a raw operation: each a hint of the program, once, and read by nothing before.
    fn raw_hints(&self, hints: &[TermId]) -> Result<(), String> {
        for (k, &h) in hints.iter().enumerate() {
            let name = self.named.iter().find(|n| n.1 == h).map_or("a value", |n| n.0.as_str());
            if !self.hints.iter().any(|x| x.1 == h) {
                return Err(format!("{name} is not a hint: raw code takes only hints off the altstack"));
            }
            if hints[..k].contains(&h) {
                return Err(format!("the hint {name} is taken twice"));
            }
            if self.lines.iter().any(|l| l.operands.contains(&h) || l.hints.contains(&h)) {
                return Err(format!("the hint {name} is read before: a hint raw code takes is read by it alone"));
            }
        }
        Ok(())
    }

    /// A raw operation: `code` on `operands` and `hints`, leaving the values named `results`, with sizes declared
    /// for them taken as given. The same code on the same operands and hints is the same operation. Code that only
    /// pushes, without operands or hints, is an ordinary operation.
    pub(crate) fn raw_op(
        &mut self,
        results: &[String],
        sizes: Vec<(String, String)>,
        operands: Vec<TermId>,
        hints: Vec<TermId>,
        code: Vec<u8>,
        number: usize,
    ) -> Result<(), String> {
        if !code.is_empty() && operands.is_empty() && hints.is_empty() && pushes_only(&code) {
            return self.operation(results, sizes, operands, code, number);
        }
        let made = self.raw_values(&code, &operands, &hints, results.len())?;
        let args = self.raw_args(&code, &operands, &hints);
        if !hints.is_empty() && !self.guard.is_empty() {
            return Err("raw code that takes hints inside a branch is not done yet".into());
        }
        let known = self.applications.contains(&(RAW, args.clone(), self.sorted_guard()));
        if !known {
            self.raw_hints(&hints)?;
        }
        self.raws.block(&code, operands.len(), hints.len(), results.len())?;
        for (name, &t) in results.iter().zip(&made) {
            self.bind(name, t)?;
        }
        // what raw instructions leave is as the line says
        for (name, size) in sizes {
            self.declare(&name, &size, number, true)?;
        }
        let application = (RAW, args.clone(), self.sorted_guard());
        if !self.applications.insert(application) {
            return Ok(());
        }
        let leaves = results.len() as u8;
        let (fixed, taken) = (RawCode::Fixed(code.clone()), hints.clone());
        self.raws.op(RawOp { operands: operands.clone(), hints: taken, args, leaves, code: fixed })?;
        let orders = vec![(0..operands.len()).collect()];
        self.lines.push(Parsed { operands, hints, results: made, code, number, orders, kind: Kind::Raw });
        Ok(())
    }

    fn sorted_guard(&self) -> Guard {
        let mut guard = self.guard.clone();
        guard.sort_unstable();
        guard.dedup();
        guard
    }

    /// What a raw operation that reads table `t` leaves, and what it applies: its code for `k` = 0, the table's
    /// entries and the operands.
    pub(crate) fn raw_reading_values(
        &mut self,
        t: usize,
        reading: &Reading,
        operands: &[TermId],
        results: usize,
    ) -> Result<(Vec<TermId>, Vec<TermId>), String> {
        let code = reading.bytes(0);
        first_instruction(&code)?;
        if results > u8::MAX as usize {
            return Err("too many results".into());
        }
        let entries = self.terms.intern(Term::Items(self.tables[t].1.clone()));
        let args = [vec![self.terms.intern(Term::Const(code.to_vec())), entries], operands.to_vec()].concat();
        let made = (0..results as u8).map(|out| self.terms.intern(Term::App { op: RAW, args: args.clone(), out }));
        Ok((made.collect(), args))
    }

    /// A raw operation that reads table `t`: its code is `reading`'s for where the table lies when it runs. The
    /// same table, code at `k` = 0 and operands are the same operation.
    pub(crate) fn raw_reading(
        &mut self,
        results: &[String],
        t: usize,
        reading: Reading,
        operands: Vec<TermId>,
        number: usize,
    ) -> Result<(), String> {
        let (made, args) = self.raw_reading_values(t, &reading, &operands, results.len())?;
        for (name, &t) in results.iter().zip(&made) {
            self.bind(name, t)?;
        }
        if !self.applications.insert((RAW, args.clone(), self.sorted_guard())) {
            return Ok(());
        }
        let code = reading.bytes(0).to_vec();
        let r = self.raws.readings.len();
        self.raws.readings.push(Arc::new(reading));
        let layout: Vec<TermId> = self.tables[t].1.iter().rev().copied().collect();
        let leaves = results.len() as u8;
        let code_of = RawCode::Reading { reading: r, layout };
        let raw = RawOp { operands: operands.clone(), hints: Vec::new(), args, leaves, code: code_of };
        self.raws.op(raw)?;
        let orders = vec![(0..operands.len()).collect()];
        let kind = Kind::RawRead(t as u32, r as u32);
        self.lines.push(Parsed { operands, hints: Vec::new(), results: made, code, number, orders, kind });
        Ok(())
    }

    /// `if cond`, `else` and `end`. What a side names is gone at its end.
    fn branch(&mut self, word: &str, rest: &str, number: usize) -> Result<(), String> {
        match word {
            "if" => {
                let cond = self.env.get(rest).copied().ok_or(format!("{rest} is not defined"))?;
                self.applied_at.entry((OP_IF, vec![cond])).or_insert(number);
                let mut guard = self.guard.clone();
                guard.sort_unstable();
                guard.dedup();
                self.applications.insert((OP_IF, vec![cond], guard));
                self.read.push(cond);
                self.guard.push((cond, true));
                self.open.push(Branch { cond, outer: self.env.clone(), then: None, other: HashMap::new() });
                self.branches = true;
            }
            "else" => {
                let open = self.open.last_mut().filter(|b| b.then.is_none() && rest.is_empty());
                let open = open.ok_or("`else` without `if`, or a second `else`")?;
                open.then = Some(std::mem::replace(&mut self.env, open.outer.clone()));
                self.guard.last_mut().expect("a branch is open").1 = false;
            }
            _ => {
                let mut closed = self.open.pop().filter(|_| rest.is_empty()).ok_or("`end` without `if`")?;
                self.guard.pop();
                let last = std::mem::replace(&mut self.env, closed.outer.clone());
                match closed.then {
                    Some(_) => closed.other = last,
                    None => (closed.then, closed.other) = (Some(last), closed.outer.clone()),
                }
                self.closed = Some(closed);
            }
        }
        Ok(())
    }

    /// `name = a else b`, after `end`: the value that is `a` of the first side or `b` of the second.
    fn merge(&mut self, name: &str, sides: &str, number: usize) -> Result<(), String> {
        let closed = self.closed.as_ref().ok_or("a value is merged right after the `end` of its branch")?;
        let (then, other) = sides.split_once(" else ").expect("checked");
        let value = |names: &HashMap<String, TermId>, n: &str| {
            names.get(n.trim()).copied().ok_or(format!("{} is not defined on that side", n.trim()))
        };
        let (then, other) = (value(closed.then.as_ref().expect("ended"), then)?, value(&closed.other, other)?);
        let (name, size) = name.split_once(':').map_or((name, None), |(name, size)| (name, Some(size)));
        if !name_ok(name) {
            return Err(format!("{name} is not a name"));
        }
        let t = self.terms.select(closed.cond, then, other);
        self.bind(name, t)?;
        if let Some(size) = size {
            self.declare(name, size, number, false)?;
        }
        self.read.extend([then, other]);
        if then != other {
            self.merged.push((t, name.to_string(), number));
        }
        Ok(())
    }

    /// The items `code` leaves when run on `operands` alone, and what it applies.
    pub(crate) fn run(
        &mut self,
        code: &[u8],
        operands: Vec<TermId>,
    ) -> Result<(Vec<TermId>, BTreeSet<Application>), String> {
        let mut m = Machine::new(&mut self.terms, operands, Vec::new());
        m.guard = self.guard.clone();
        m.tables = !self.tables.is_empty();
        m.run(code).map_err(|e| format!("{e} (an operation reaches only its operands)"))?;
        if !m.alt.is_empty() {
            return Err("the instructions leave items on the altstack".into());
        }
        Ok((m.stack, m.applied))
    }

    pub(crate) fn finish(mut self) -> Result<Program, String> {
        if !self.open.is_empty() {
            return Err("`if` without `end`".into());
        }
        let labels = std::mem::take(&mut self.labels);
        let place = |number: usize| labels.get(number).cloned().unwrap_or_else(|| format!("line {number}"));
        let input = self.input.take().unwrap_or_default();
        let (out_stack, out_alt, out_line) = self.output.take().ok_or("no `out` line")?;
        let side = |names: &[String]| {
            let terms = names.iter().map(|n| self.env.get(n).copied().ok_or(format!("{n} is not defined")));
            terms.collect::<Result<Vec<_>, _>>().map_err(|e| format!("{}: {e}", place(out_line)))
        };
        let output = (side(&out_stack)?, side(&out_alt)?);
        // every result is used, so no operation is left out
        let mut read: HashSet<TermId> =
            output.0.iter().chain(&output.1).chain(&self.dropped).chain(&self.read).copied().collect();
        read.extend(self.lines.iter().flat_map(|l| l.operands.iter().copied()));
        let used = |t: TermId| read.contains(&t);
        if let Some((_, name, number)) = self.merged.iter().find(|m| !used(m.0)) {
            return Err(format!("{}: {name} is never used", place(*number)));
        }
        for (name, t, number) in &self.hints {
            let readers = self.lines.iter().filter(|l| l.operands.contains(t) || l.hints.contains(t));
            match readers.clone().count() {
                0 => return Err(format!("{}: the hint {name} is never read by an operation", place(*number))),
                1 => {}
                _ => {
                    if let Some(raw) = readers.clone().find(|l| l.hints.contains(t)) {
                        let other = readers.clone().find(|l| l.number != raw.number).unwrap_or(raw);
                        return Err(format!(
                            "{}: the hint {name} is taken by raw code and read by another operation",
                            place(other.number.max(raw.number))
                        ));
                    }
                }
            }
            if self.lines.iter().any(|l| l.hints.contains(t)) && output.0.iter().chain(&output.1).any(|o| o == t) {
                return Err(format!("{}: the hint {name} is taken by raw code: it is no output", place(out_line)));
            }
        }
        // raw code that takes hints finds them on top of the altstack: nothing may take the altstack inputs, which
        // lie below them, off before
        if self.lines.iter().any(|l| !l.hints.is_empty()) && !input.1.is_empty() {
            let kept = output.1.starts_with(&input.1)
                && !input.1.iter().any(|t| output.0.contains(t) || output.1[input.1.len()..].contains(t))
                && !self.lines.iter().any(|l| l.operands.iter().any(|o| input.1.contains(o)));
            if !kept {
                return Err("a program with raw code that takes hints keeps its altstack inputs where they are: \
                            no operation reads them, and they are the first altstack outputs"
                    .into());
            }
        }
        for line in &self.lines {
            if let Some(&t) = line.results.iter().find(|&&t| !line.operands.contains(&t) && !used(t)) {
                let name = self.named.iter().find(|(_, v)| *v == t).map(|(n, _)| n.as_str());
                let (name, number) = (name.unwrap_or("a result"), line.number);
                return Err(format!(
                    "{}: {name} is never used; list it in `out`, or say `drop {name}` if that is meant",
                    place(number)
                ));
            }
        }
        // each value's first name, for messages
        let mut by_term = HashMap::new();
        for (name, t) in &self.named {
            by_term.entry(*t).or_insert_with(|| name.clone());
        }
        let mut program = Program {
            terms: self.terms,
            names: by_term,
            before: input.clone(),
            after: output.clone(),
            operations: self.lines.len(),
            unschedulable: None,
            wide: None,
            compact: None,
            applications: settle(self.applications),
            raws: Arc::new(std::mem::take(&mut self.raws)),
            sizes: Vec::new(),
            given: Vec::new(),
            hints: self.hints.iter().map(|h| h.0.clone()).collect(),
            hint_terms: self.hints.iter().map(|h| h.1).collect(),
            placed: None,
            taken: Vec::new(),
            alt_inputs: input.1.len(),
            tables: self.tables.iter().map(|t| t.0.clone()).collect(),
        };
        let hint_name = |t: &TermId| self.hints.iter().find(|h| h.1 == *t).expect("a hint").0.clone();
        program.taken = self
            .lines
            .iter()
            .filter(|l| !l.hints.is_empty())
            .map(|l| l.hints.iter().map(hint_name).collect())
            .collect();
        // the sizes: no opcode that cannot pass, and every value of the size declared for it
        for (name, size) in std::mem::take(&mut self.declared_out) {
            let term = self.env.get(&name).copied().ok_or(format!("{}: {name} is not defined", place(out_line)))?;
            let size = Size::parse(&size).map_err(|e| format!("{}: {e}", place(out_line)))?;
            self.declared.push(Declared { name, term, text: String::new(), size, line: out_line, given: false });
        }
        let mut given: HashMap<TermId, Size> = HashMap::new();
        for d in self.declared.iter().filter(|d| d.given) {
            let size = match given.get(&d.term) {
                Some(other) => other.meet(&d.size).ok_or(format!(
                    "{}: {} has another size than was declared for it before",
                    place(d.line),
                    d.name
                ))?,
                None => d.size.clone(),
            };
            given.insert(d.term, size);
        }
        let name = |t: TermId| program.terms.show(t, &program.names);
        let located = |w: Wrong| match self.applied_at.get(&w.at) {
            Some(&line) => format!("{}: {}", place(line), w.message),
            None => w.message,
        };
        let of = sizes(&program.terms, &given, &program.applications, &name).map_err(located)?;
        for d in self.declared.iter().filter(|d| !d.given) {
            let size = &of[d.term as usize];
            if !size.within(&d.size) {
                let (line, name, size, declared) = (d.line, &d.name, size.show(), d.size.show());
                return Err(format!("{}: {name} is {size}, not {declared} as declared", place(line)));
            }
        }
        // a given size that the rules establish by themselves is not one to take on trust
        let alone = sizes(&program.terms, &HashMap::new(), &program.applications, &name).ok();
        let mut on_trust = Vec::new();
        for d in self.declared.iter().filter(|d| d.given) {
            let entry = format!("{}:{}", d.name, d.text);
            if !alone.as_ref().is_some_and(|of| of[d.term as usize].within(&d.size)) && !on_trust.contains(&entry) {
                on_trust.push(entry);
            }
        }
        let mut seen = std::collections::HashSet::new();
        let named = self.named.iter().filter(|(name, _)| seen.insert(name.as_str()));
        let shown: Vec<(String, String)> = named.map(|(name, t)| (name.clone(), of[*t as usize].show())).collect();
        (program.sizes, program.given) = (shown, on_trust);
        if self.branches {
            let why = "a program with branches can be verified, but not scheduled: `gsr build` schedules its parts";
            program.unschedulable = Some(why.into());
            return Ok(program);
        }
        // the hints wait on the altstack above its inputs, in the order declared until they are placed
        let hinted = (input.0.clone(), [&input.1[..], &program.hint_terms].concat());
        let mut wide = wide(&self.lines, &hinted, &output, &of);
        wide.hints = wide.input.1[input.1.len()..].to_vec();
        wide.tables = self.tables.iter().map(|t| t.1.len()).collect();
        wide.readings = program.raws.readings.clone();
        // the search does not know tables: a program with one goes to the greedy scheduler and the windows
        program.compact = Compact::of(&wide).filter(|_| self.tables.is_empty()).map(Box::new);
        program.wide = Some(Box::new(wide));
        Ok(program)
    }
}

/// The program with values as indices, in the order they are first named (inputs, operations, outputs). `of` has
/// the size of every term.
fn wide(
    parsed: &[Parsed],
    input: &(Vec<TermId>, Vec<TermId>),
    output: &(Vec<TermId>, Vec<TermId>),
    of: &[Size],
) -> Wide {
    let mut values: Vec<TermId> = Vec::new();
    let mut known: HashMap<TermId, u32> = HashMap::new();
    let mut index = |terms: &[TermId]| {
        let ids = terms.iter().map(|&t| {
            *known.entry(t).or_insert_with(|| {
                values.push(t);
                values.len() as u32 - 1
            })
        });
        ids.collect::<Vec<u32>>()
    };
    let input = (index(&input.0), index(&input.1));
    let mut lines = Vec::with_capacity(parsed.len());
    for Parsed { operands, hints, results, code, orders, kind, .. } in parsed {
        let (operands, hints, results) = (index(operands), index(hints), index(results));
        let mut consumes: Vec<(u32, u32)> = Vec::new();
        for &v in &operands {
            let taken = operands.iter().filter(|&&o| o == v).count();
            let left = results.iter().filter(|&&r| r == v).count();
            if taken > left && consumes.iter().all(|c| c.0 != v) {
                consumes.push((v, (taken - left) as u32));
            }
        }
        let repeatable = operands.is_empty() && hints.is_empty() && results.len() == 1 && code.len() <= REPEAT_BYTES;
        // a repeatable one is priced below, as a push of its value
        let picks = u64::from(matches!(kind, Kind::Read(_)));
        let instructions = (decode(code).map_or(code.len(), |d| d.main.len()) as u64 + picks).max(1);
        lines.push(Line {
            arrangements: orders.iter().map(|o| o.iter().map(|&i| operands[i]).collect()).collect(),
            repeatable,
            varops: BASE * instructions,
            instructions,
            code: code.clone(),
            consumes,
            operands,
            hints,
            results,
            kind: *kind,
        });
    }
    let output = (index(&output.0), index(&output.1));
    let mut repeatable = vec![false; values.len()];
    for line in lines.iter().filter(|l| l.repeatable) {
        repeatable[line.results[0] as usize] = true;
    }
    let spans: Vec<u64> = values.iter().map(|&t| span(of[t as usize].most_bytes())).collect();
    for line in lines.iter_mut().filter(|l| l.repeatable) {
        line.varops = BASE + write(spans[line.results[0] as usize]);
    }
    Wide { input, output, lines, repeatable, spans, hints: Vec::new(), tables: Vec::new(), readings: Vec::new() }
}

pub(crate) fn permutations(n: usize) -> Vec<Vec<usize>> {
    if n == 0 {
        return vec![Vec::new()];
    }
    let mut out = Vec::new();
    for p in permutations(n - 1) {
        for at in (0..n).rev() {
            let mut q = p.clone();
            q.insert(at, n - 1);
            out.push(q);
        }
    }
    out
}

/// Finds stack code for `program`, trying each beam width in `beams` with each of two rankings (in parallel) and
/// keeping the smallest result, the first on a tie. A program above the limits of the search (128 operations, 250
/// values) is scheduled by [`schedule_greedy`](crate::schedule_greedy) and then searched window by window, a few
/// operations at a time with a beam of its own: `beams` is not used and `tried` is empty. Fails for a program with
/// branches, or if the result does not pass [`Program::verify`], which would be an error of
/// this function.
pub fn schedule(program: &Program, beams: &[usize]) -> Result<Scheduled, String> {
    schedule_for(program, beams, Cost::Bytes)
}

/// [`schedule`] for the least `cost`: with [`Cost::Varops`], the script whose copies, moves and pushes cost the
/// fewest varops, which may be longer.
pub fn schedule_for(program: &Program, beams: &[usize], cost: Cost) -> Result<Scheduled, String> {
    schedule_within(program, beams, cost, Limits::default())
}

/// [`schedule_for`] keeping to `limits`: a program the search takes whole is searched as before, and where its
/// result has more items than `limits` allow, scheduled as a long program too, keeping the one with fewer items.
/// A long program keeps to them as [`schedule_greedy_within`](crate::schedule_greedy_within) does, and its
/// windows do not go over them where the greedy moves do not.
pub fn schedule_within(program: &Program, beams: &[usize], cost: Cost, limits: Limits) -> Result<Scheduled, String> {
    schedule_charged_within(program, beams, cost, 0, limits.max_items).map(|(found, _)| found)
}

/// [`schedule_for`] with `substituted` varops more for every instruction: what a macro adds to each of its
/// instructions every time it runs, for code that will be the body of one. With the varops of the copies, moves
/// and pushes found, that charge included.
pub(crate) fn schedule_charged(
    program: &Program,
    beams: &[usize],
    cost: Cost,
    substituted: u64,
) -> Result<(Scheduled, u64), String> {
    schedule_charged_within(program, beams, cost, substituted, None)
}

/// [`schedule_charged`] with the moves of the result, by the operations of [`Program::wide`].
pub(crate) fn schedule_charged_moves(
    program: &Program,
    beams: &[usize],
    cost: Cost,
    substituted: u64,
) -> Result<(Scheduled, u64, Vec<Move>), String> {
    if let Some(why) = &program.unschedulable {
        return Err(why.clone());
    }
    match program.unplaced() {
        true => crate::hints::schedule_hinted(program, beams, cost, substituted, false, None),
        false => schedule_moves(program, beams, cost, substituted, None),
    }
}

fn schedule_charged_within(
    program: &Program,
    beams: &[usize],
    cost: Cost,
    substituted: u64,
    max: Option<usize>,
) -> Result<(Scheduled, u64), String> {
    if let Some(why) = &program.unschedulable {
        return Err(why.clone());
    }
    let found = match program.unplaced() {
        true => crate::hints::schedule_hinted(program, beams, cost, substituted, false, max),
        false => schedule_moves(program, beams, cost, substituted, max),
    };
    found.map(|(found, charged, _)| (found, charged))
}

/// The moves `moves` of `first` replayed on `second`, a program with the same operations on other stacks: each
/// copy or move of an item is made of the item that corresponds to it, at the depth it has there, and a copy or
/// move of several items is kept where they lie as they did and else written as copies and moves of each. Items
/// of `second` that no operation reads and that correspond to none stay where they are. `None` where the programs
/// do not correspond, have hints or tables, or an item cannot be followed; the result is not checked here.
pub(crate) fn replay(first: &Program, moves: &[Move], second: &Program) -> Option<Vec<Move>> {
    let (a, b) = (first.wide().ok()?, second.wide().ok()?);
    let plain = |w: &Wide| w.hints.is_empty() && w.tables.is_empty() && w.readings.is_empty();
    if a.lines.len() != b.lines.len() || !plain(a) || !plain(b) {
        return None;
    }
    // the values that correspond, by the operations that read and make them
    let mut map: HashMap<u32, u32> = HashMap::new();
    for (x, y) in a.lines.iter().zip(&b.lines) {
        let same = x.code == y.code
            && x.operands.len() == y.operands.len()
            && x.results.len() == y.results.len()
            && x.repeatable == y.repeatable
            && x.kind == y.kind;
        if !same {
            return None;
        }
        for (&u, &v) in x.operands.iter().chain(&x.results).zip(y.operands.iter().chain(&y.results)) {
            if *map.entry(u).or_insert(v) != v {
                return None;
            }
        }
    }
    let mut r = Replay::default();
    r.s1 = r.tokens(a.input.0.len());
    r.a1 = r.tokens(a.input.1.len());
    r.s2 = r.tokens(b.input.0.len());
    r.a2 = r.tokens(b.input.1.len());
    // each item of `first` whose value corresponds, with an item of that value in `second`
    for (items1, toks1, items2, toks2) in
        [(&a.input.0, r.s1.clone(), &b.input.0, r.s2.clone()), (&a.input.1, r.a1.clone(), &b.input.1, r.a2.clone())]
    {
        let mut taken = vec![false; items2.len()];
        for (k, u) in items1.iter().enumerate() {
            let Some(&v) = map.get(u) else { continue };
            let at = (0..items2.len()).find(|&j| !taken[j] && items2[j] == v)?;
            taken[at] = true;
            r.twin.insert(toks1[k], toks2[at]);
        }
    }
    for &mv in moves {
        r.step(mv, a)?;
    }
    Some(r.out)
}

/// The two stacks of [`replay`] as tokens, the items of the first with the items of the second that correspond to
/// them, and the moves made on the second.
#[derive(Default)]
struct Replay {
    s1: Vec<usize>,
    a1: Vec<usize>,
    s2: Vec<usize>,
    a2: Vec<usize>,
    twin: HashMap<usize, usize>,
    next: usize,
    out: Vec<Move>,
}

impl Replay {
    fn tokens(&mut self, n: usize) -> Vec<usize> {
        (0..n).map(|_| self.fresh()).collect()
    }

    fn fresh(&mut self) -> usize {
        self.next += 1;
        self.next - 1
    }

    /// `mv` on a stack of tokens, each copy a new token: the copies, each with what it copies.
    fn apply(&mut self, second: bool, mv: Move) -> Vec<(usize, usize)> {
        let (before, mut stack, mut alt) = match second {
            false => (self.s1.len(), std::mem::take(&mut self.s1), std::mem::take(&mut self.a1)),
            true => (self.s2.len(), std::mem::take(&mut self.s2), std::mem::take(&mut self.a2)),
        };
        shuffle_items(&mut stack, &mut alt, mv);
        let mut copies = Vec::new();
        let copied = match mv {
            Move::Pick(_) | Move::Op(OP_DUP | OP_OVER | OP_TUCK) => 1,
            Move::Op(OP_2DUP | OP_2OVER) => 2,
            Move::Op(OP_3DUP) => 3,
            _ => 0,
        };
        // the copies lie on top, but for OP_TUCK under the top two
        let at: Vec<usize> = match mv {
            Move::Op(OP_TUCK) => vec![before - 2],
            _ => (stack.len() - copied..stack.len()).collect(),
        };
        for k in at.into_iter().take(copied) {
            let token = self.fresh();
            copies.push((token, stack[k]));
            stack[k] = token;
        }
        match second {
            false => (self.s1, self.a1) = (stack, alt),
            true => (self.s2, self.a2) = (stack, alt),
        }
        copies
    }

    /// Makes `mv` on the second stack.
    fn make(&mut self, mv: Move) -> Vec<(usize, usize)> {
        self.out.push(mv);
        self.apply(true, mv)
    }

    /// The depth of token `t` on the second stack.
    fn depth(&self, t: usize) -> Option<usize> {
        Some(self.s2.len() - 1 - self.s2.iter().rposition(|x| *x == t)?)
    }

    /// Brings the tokens `list` of the second stack to its top, the first lowest.
    fn raise(&mut self, list: &[usize]) -> Option<()> {
        if self.s2.len() >= list.len() && self.s2[self.s2.len() - list.len()..] == *list {
            return Some(());
        }
        for &t in list {
            match self.depth(t)? {
                0 => {}
                1 => drop(self.make(Move::Op(OP_SWAP))),
                2 => drop(self.make(Move::Op(OP_ROT))),
                d => drop(self.make(Move::Roll(d as u32))),
            }
        }
        Some(())
    }

    /// Copies token `t` of the second stack to its top: the new token.
    fn copy(&mut self, t: usize) -> Option<usize> {
        let mv = match self.depth(t)? {
            0 => Move::Op(OP_DUP),
            1 => Move::Op(OP_OVER),
            d => Move::Pick(d as u32),
        };
        Some(self.make(mv)[0].0)
    }

    /// The move `mv` of the first program, made on both.
    fn step(&mut self, mv: Move, a: &Wide) -> Option<()> {
        match mv {
            Move::Line(i) => {
                let line = &a.lines[i as usize];
                let k = line.operands.len();
                let top = self.s1.get(self.s1.len().checked_sub(k)?..)?.to_vec();
                let twins: Vec<usize> = top.iter().map(|t| self.twin.get(t).copied()).collect::<Option<_>>()?;
                self.raise(&twins)?;
                self.out.push(mv);
                self.s1.truncate(self.s1.len() - k);
                self.s2.truncate(self.s2.len() - k);
                for _ in 0..line.results.len() {
                    let (t1, t2) = (self.fresh(), self.fresh());
                    self.s1.push(t1);
                    self.s2.push(t2);
                    self.twin.insert(t1, t2);
                }
            }
            // an item that nothing reads, parked on the altstack, stays where it lies
            Move::Op(OP_FROMALTSTACK) => {
                let t1 = *self.a1.last()?;
                if let Some(&t2) = self.twin.get(&t1) {
                    if self.a2.last() != Some(&t2) {
                        return None;
                    }
                    self.make(mv);
                }
                self.apply(false, mv);
            }
            Move::Op(OP_TOALTSTACK) => {
                if let Some(&t) = self.twin.get(self.s1.last()?) {
                    self.raise(&[t])?;
                    self.make(mv);
                }
                self.apply(false, mv);
            }
            Move::Pick(d) => {
                let src = *self.s1.get(self.s1.len().checked_sub(d as usize + 1)?)?;
                let t = *self.twin.get(&src)?;
                let new2 = self.copy(t)?;
                let new1 = self.apply(false, mv)[0].0;
                self.twin.insert(new1, new2);
            }
            Move::Roll(d) => {
                let src = *self.s1.get(self.s1.len().checked_sub(d as usize + 1)?)?;
                let t = *self.twin.get(&src)?;
                self.raise(&[t])?;
                self.apply(false, mv);
            }
            Move::Op(op) => {
                let reach = match op {
                    OP_DUP | OP_DROP => 1,
                    OP_OVER | OP_2DUP | OP_TUCK | OP_SWAP | OP_NIP | OP_2DROP => 2,
                    OP_3DUP | OP_ROT => 3,
                    OP_2OVER | OP_2SWAP => 4,
                    OP_2ROT => 6,
                    _ => return None,
                };
                let base = self.s1.len().checked_sub(reach)?;
                let region = self.s1[base..].to_vec();
                // an item without one that corresponds to it is one that nothing reads: it is left where it lies
                let twins: Vec<Option<usize>> = region.iter().map(|t| self.twin.get(t).copied()).collect();
                let copies1 = self.apply(false, mv);
                let top = self.s2.len().checked_sub(reach).map(|k| &self.s2[k..]);
                if top.is_some_and(|top| top.iter().zip(&twins).all(|(x, t)| Some(*x) == *t)) {
                    // the items lie as they did: the same move
                    let copies2 = self.make(mv);
                    for ((c1, _), (c2, _)) in copies1.iter().zip(&copies2) {
                        self.twin.insert(*c1, *c2);
                    }
                    return Some(());
                }
                // what it drops, then what it leaves, each raised or copied to the top in turn
                let after = self.s1[base..].to_vec();
                for t in region.iter().filter(|t| !after.contains(t)) {
                    if let Some(&u) = self.twin.get(t) {
                        self.raise(&[u])?;
                        self.make(Move::Op(OP_DROP));
                    }
                }
                for t in after {
                    match copies1.iter().find(|c| c.0 == t) {
                        Some(&(_, of)) => {
                            let new2 = self.copy(*self.twin.get(&of)?)?;
                            self.twin.insert(t, new2);
                        }
                        None => {
                            if let Some(&u) = self.twin.get(&t) {
                                self.raise(&[u])?;
                            }
                        }
                    }
                }
            }
        }
        Some(())
    }
}

/// [`schedule_charged`] for a program without hints to place, with the moves of the result.
pub(crate) fn schedule_moves(
    program: &Program,
    beams: &[usize],
    cost: Cost,
    substituted: u64,
    max: Option<usize>,
) -> Result<(Scheduled, u64, Vec<Move>), String> {
    let Some(compact) = program.compact.as_deref() else {
        return crate::window::schedule_long(program, cost, substituted, max);
    };
    let plain = compact.plain();
    let plain_bytes = compact.code(&plain).len();
    program.verify(&compact.code(&plain)).map_err(|e| format!("internal error, the plain schedule is wrong: {e}"))?;
    // (objective, the other) of a schedule
    let measure = |moves: &[Move]| {
        let (bytes, varops) = (compact.code(moves).len() as u64, compact.varops(moves, substituted));
        match cost {
            Cost::Bytes => (bytes, varops),
            Cost::Varops => (varops, bytes),
        }
    };
    // what the search counts besides the moves: each operation, once
    let once = compact.lines.iter().filter(|l| !l.repeatable);
    let operations: u64 = once.map(|l| l.varops + substituted * l.instructions).sum();
    // long raw code is searched as short: it runs once in every schedule
    let long_raw = |l: &Line| searched_code(&l.code, l.kind, l.repeatable).len() < l.code.len();
    let capped = compact.lines.iter().any(long_raw).then(|| compact.searched());
    let searching = capped.as_ref().unwrap_or(compact);
    let searched_plain = searching.code(&plain).len();
    // the items at the bottom that stay in place and are only read are left out of the search's states
    let pinned = searching.pinned(PINNED_LEAST);
    let searching = pinned.as_ref().unwrap_or(searching);
    let (start, target) = (searching.start(), searching.target());
    let limit = |searched: Cost| match searched {
        Cost::Bytes => searched_plain as u64,
        Cost::Varops => compact.varops(&plain, substituted) + operations,
    };
    // for the fewest varops, the searches by bytes too: at a narrow beam they often find fewer varops, as the
    // search by varops keeps a beam for every 300 varops and not for every byte
    let costs: &[Cost] = if cost == Cost::Varops { &[Cost::Varops, Cost::Bytes] } else { &[Cost::Bytes] };
    let configs: Vec<(usize, (u32, u32), Cost)> =
        beams.iter().flat_map(|&b| RANKINGS.iter().flat_map(move |&w| costs.iter().map(move |&c| (b, w, c)))).collect();
    let narrowest = beams.iter().copied().min().unwrap_or(0);
    let searched: Vec<Searched> = std::thread::scope(|s| {
        let (start, target, limit) = (&start, &target, &limit);
        let handles: Vec<_> = configs
            .iter()
            .map(|&(beam, weights, searched)| {
                s.spawn(move || {
                    let work = if beam == narrowest { NARROWEST_WORK } else { SEARCH_WORK };
                    searching.search(start, target, beam, weights, searched, substituted, limit(searched), work)
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("search thread panicked")).collect()
    });
    let stopped = searched.iter().any(|s| matches!(s, Searched::Stopped));
    let found: Vec<((u64, u64), Vec<Move>)> = searched
        .into_iter()
        .map(|s| match s {
            Searched::Found(moves) if pinned.is_some() => searching.unpinned(&moves),
            Searched::Found(moves) => moves,
            _ => plain.clone(),
        })
        .map(|moves| (measure(&moves), moves))
        .collect();
    let size = |beam: usize| {
        let found = configs.iter().zip(&found).filter(|(c, _)| c.0 == beam).map(|(_, f)| compact.code(&f.1).len());
        found.min().filter(|&n| n < plain_bytes)
    };
    let tried = beams.iter().map(|&b| (b, size(b))).collect();
    let best = found.into_iter().reduce(|best, f| if f.0 < best.0 { f } else { best });
    let moves = best.map_or(plain, |b| b.1);
    let (script, varops) = (compact.code(&moves), compact.varops(&moves, 0));
    program.verify(&script).map_err(|e| format!("internal error, the schedule is wrong: {e}"))?;
    let charged = compact.varops(&moves, substituted);
    let peak_items = compact.peak(&moves);
    let mut found =
        (Scheduled { script, plain_bytes, tried, varops, hints: program.queue().to_vec(), peak_items }, charged, moves);
    // where a search gave up, the greedy schedule improved window by window may do better than what the others found
    if stopped {
        let long = crate::window::schedule_long(program, cost, substituted, max)?;
        let key = |f: &(Scheduled, u64, Vec<Move>)| match cost {
            Cost::Bytes => (f.0.script.len() as u64, f.1),
            Cost::Varops => (f.1, f.0.script.len() as u64),
        };
        if key(&long) < key(&found) {
            found = long;
        }
    }
    match max {
        Some(max) if found.0.peak_items > max => {
            let long = crate::window::schedule_long(program, cost, substituted, Some(max))?;
            Ok(if long.0.peak_items < found.0.peak_items { long } else { found })
        }
        _ => Ok(found),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Move {
    /// An operation.
    Line(u32),
    /// An opcode that copies or moves items.
    Op(u8),
    /// `<d> OP_PICK`, `<d> OP_ROLL`.
    Pick(u32),
    Roll(u32),
}

#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct State {
    stack: Vec<u8>,
    alt: Vec<u8>,
    /// The operations that ran, one bit each; repeatable ones are not recorded.
    done: u128,
}

/// What a search came to: the moves it found, none cheaper than its limit, or that it gave up.
enum Searched {
    Found(Vec<Move>),
    Nothing,
    Stopped,
}

/// A map by the fingerprint of a state, which is a hash already.
type Fingerprinted<V> = HashMap<u64, V, BuildHasherDefault<Fingerprint>>;

/// The hasher of [`Fingerprinted`]: the fingerprint itself.
#[derive(Default)]
struct Fingerprint(u64);

impl Hasher for Fingerprint {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ b as u64;
        }
    }

    fn write_u64(&mut self, n: u64) {
        self.0 = n;
    }
}

/// The state a search ends in, and per value its last place on that state's stack and whether it is on its
/// altstack (only).
struct Target {
    state: State,
    place: Vec<Option<u8>>,
    alt: Vec<bool>,
    alt_only: Vec<bool>,
    /// The copies of each value on the stacks of the target.
    want: Vec<u8>,
}

/// The copies of each value on the stacks, and how many the target and the operations still to run want.
struct Counts {
    copies: Vec<u8>,
    want: Vec<u8>,
}

impl Counts {
    /// Whether the values of `items` can be copied without making more copies than are wanted.
    fn room(&self, items: &[u8]) -> bool {
        items.iter().all(|&v| {
            let more = items.iter().filter(|&&i| i == v).count();
            self.copies[v as usize] as usize + more <= self.want[v as usize] as usize
        })
    }

    /// Whether `items` can be dropped: each has more copies than are wanted.
    fn surplus(&self, items: &[u8]) -> bool {
        items.iter().all(|&v| {
            let fewer = items.iter().filter(|&&i| i == v).count();
            self.copies[v as usize] as usize >= self.want[v as usize] as usize + fewer
        })
    }
}

pub(crate) const OP_TOALTSTACK: u8 = 0x6b;
pub(crate) const OP_FROMALTSTACK: u8 = 0x6c;
pub(crate) const OP_2DROP: u8 = 0x6d;
pub(crate) const OP_2DUP: u8 = 0x6e;
pub(crate) const OP_3DUP: u8 = 0x6f;
pub(crate) const OP_2OVER: u8 = 0x70;
pub(crate) const OP_2ROT: u8 = 0x71;
pub(crate) const OP_2SWAP: u8 = 0x72;
pub(crate) const OP_DROP: u8 = 0x75;
pub(crate) const OP_DUP: u8 = 0x76;
pub(crate) const OP_NIP: u8 = 0x77;
pub(crate) const OP_OVER: u8 = 0x78;
pub(crate) const OP_PICK: u8 = 0x79;
pub(crate) const OP_ROLL: u8 = 0x7a;
pub(crate) const OP_ROT: u8 = 0x7b;
pub(crate) const OP_SWAP: u8 = 0x7c;
pub(crate) const OP_TUCK: u8 = 0x7d;
pub(crate) const OP_ADD: u8 = 0x93;

/// Ranks are in twentieths of a byte.
const UNIT: u32 = 20;

impl State {
    /// Applies a copy or a move.
    fn shuffle(&mut self, mv: Move) {
        shuffle_items(&mut self.stack, &mut self.alt, mv);
    }
}

/// Applies a copy or a move to a stack and an altstack of any items.
pub(crate) fn shuffle_items<T: Copy>(stack: &mut Vec<T>, alt: &mut Vec<T>, mv: Move) {
    let n = stack.len();
    let copy = |stack: &mut Vec<T>, depth: usize, count: usize| {
        for _ in 0..count {
            stack.push(stack[stack.len() - 1 - depth]);
        }
    };
    match mv {
        Move::Pick(d) => copy(stack, d as usize, 1),
        Move::Roll(d) => stack[n - 1 - d as usize..].rotate_left(1),
        Move::Op(OP_DUP) => copy(stack, 0, 1),
        Move::Op(OP_OVER) => copy(stack, 1, 1),
        Move::Op(OP_2DUP) => copy(stack, 1, 2),
        Move::Op(OP_3DUP) => copy(stack, 2, 3),
        Move::Op(OP_2OVER) => copy(stack, 3, 2),
        Move::Op(OP_TUCK) => stack.insert(n - 2, stack[n - 1]),
        Move::Op(OP_SWAP) => stack.swap(n - 1, n - 2),
        Move::Op(OP_ROT) => stack[n - 3..].rotate_left(1),
        Move::Op(OP_2SWAP) => stack[n - 4..].rotate_left(2),
        Move::Op(OP_2ROT) => stack[n - 6..].rotate_left(2),
        Move::Op(OP_DROP) => stack.truncate(n - 1),
        Move::Op(OP_2DROP) => stack.truncate(n - 2),
        Move::Op(OP_NIP) => drop(stack.remove(n - 2)),
        Move::Op(OP_TOALTSTACK) => alt.push(stack.pop().expect("an item")),
        Move::Op(OP_FROMALTSTACK) => stack.push(alt.pop().expect("an item")),
        Move::Op(_) | Move::Line(_) => unreachable!("not a copy or a move"),
    }
}

/// The varops of a copy or a move by BIP 440: `copied(depth)` is what writing the item `depth` below the top
/// costs.
pub(crate) fn shuffle_varops(mv: Move, copied: impl Fn(usize) -> u64) -> u64 {
    let depth = BASE + write(DEPTH_SPAN) + read(DEPTH_SPAN);
    BASE + match mv {
        Move::Pick(d) => depth + copied(d as usize),
        Move::Roll(d) => depth + shift(d as u64 + 1),
        Move::Op(OP_DUP) => copied(0),
        Move::Op(OP_OVER) => copied(1),
        Move::Op(OP_2DUP) => copied(1) + copied(0),
        Move::Op(OP_3DUP) => copied(2) + copied(1) + copied(0),
        Move::Op(OP_2OVER) => copied(3) + copied(2),
        Move::Op(OP_TUCK) => copied(0) + shift(2),
        Move::Op(OP_SWAP | OP_NIP) => shift(2),
        Move::Op(OP_ROT) => shift(3),
        Move::Op(OP_2SWAP) => shift(4),
        Move::Op(OP_2ROT) => shift(6),
        Move::Op(OP_TOALTSTACK | OP_FROMALTSTACK) => shift(1),
        Move::Op(_) | Move::Line(_) => 0,
    }
}

/// How many items `code` adds to both stacks together at most while it runs, from where it starts: the higher
/// side of a branch. `None` where the effect of one of its opcodes is not known.
pub(crate) fn rise(code: &[u8]) -> Option<i64> {
    let d = decode(code).ok()?;
    let (mut h, mut most) = (0i64, 0i64);
    let mut open: Vec<(i64, Option<i64>)> = Vec::new();
    for (t, _) in &d.main {
        let Token::Op(instruction) = t else { return None };
        match instruction[0] {
            0x63 | 0x64 => {
                h -= 1;
                open.push((h, None));
            }
            0x67 => {
                let branch = open.last_mut()?;
                branch.1 = Some(h);
                h = branch.0;
            }
            0x68 => {
                let (start, first) = open.pop()?;
                h = h.max(first.unwrap_or(start));
            }
            OP_PICK => {}
            OP_ROLL => h -= 1,
            0x73 => h += 1, // OP_IFDUP, at most
            byte => {
                let e = Opcode::from_u8(byte).stack_effect()?;
                h += i64::from(e.push) + i64::from(e.alt_push) - i64::from(e.pop) - i64::from(e.alt_pop);
            }
        }
        most = most.max(h);
    }
    Some(most)
}

/// What a copy or a move adds to the items.
fn shuffle_delta(mv: Move) -> i64 {
    match mv {
        Move::Pick(_) | Move::Op(OP_DUP | OP_OVER | OP_TUCK) => 1,
        Move::Op(OP_2DUP | OP_2OVER) => 2,
        Move::Op(OP_3DUP) => 3,
        Move::Op(OP_DROP | OP_NIP) => -1,
        Move::Op(OP_2DROP) => -2,
        _ => 0,
    }
}

/// The most items on both stacks while `moves` run from `start` items: [`Scheduled::peak_items`].
pub(crate) fn peak<I>(start: usize, moves: &[Move], lines: &[Line<I>]) -> usize {
    let (mut h, mut most) = (start as i64, start as i64);
    for &mv in moves {
        let Move::Line(i) = mv else {
            h += shuffle_delta(mv);
            most = most.max(h);
            continue;
        };
        let line = &lines[i as usize];
        if let Kind::Pin(_) = line.kind {
            continue;
        }
        let (taken, left) = ((line.operands.len() + line.hints.len()) as i64, line.results.len() as i64);
        let rise = match line.kind {
            // a read with an offset: `1 ADD PICK` for any
            Kind::Read(_) => rise(&[&line.code[..], &[0x51, OP_ADD, OP_PICK]].concat()),
            _ => rise(&line.code),
        };
        most = most.max(h + rise.unwrap_or(0).max(left - taken));
        h += left - taken;
    }
    most as usize
}

/// The script of `moves`, with `code(i)` the instructions of operation `i`.
pub(crate) fn emit<'a>(moves: &[Move], code: impl Fn(u32) -> &'a [u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &mv in moves {
        match mv {
            Move::Line(i) => out.extend(code(i)),
            Move::Op(op) => out.push(op),
            Move::Pick(d) | Move::Roll(d) => {
                out.extend(minimal_push(d as u64));
                out.push(if matches!(mv, Move::Pick(_)) { OP_PICK } else { OP_ROLL });
            }
        }
    }
    out
}

/// The bytes of a copy or a move.
pub(crate) fn move_bytes(mv: Move) -> usize {
    match mv {
        Move::Pick(d) | Move::Roll(d) => minimal_push(d as u64).len() + 1,
        Move::Op(_) => 1,
        Move::Line(_) => unreachable!("not a copy or a move"),
    }
}

/// The copy of an item that lies `below` items under the bottom of a stack of `n` items.
fn fetched(n: usize, below: u32) -> Move {
    match n as u32 + below {
        0 => Move::Op(OP_DUP),
        1 => Move::Op(OP_OVER),
        depth => Move::Pick(depth),
    }
}

/// The most moves a search tries before it gives up, at the narrowest beam of a program and at the others: the
/// narrowest one may take longer, as it is the one most likely to finish.
const NARROWEST_WORK: u64 = 8_000_000;
const SEARCH_WORK: u64 = 2_000_000;

/// The most bytes of raw code the search counts: each raw operation runs once whatever the schedule, so its
/// length only makes the search step through more sizes.
const RAW_SEARCHED: usize = 16;

/// The fewest items the search of a whole program leaves out ([`Compact::pinned`]): it takes from the search the
/// copies of two or three items at once and the moves of those items, which pay on a few of them; 12 left every
/// program of the tests as it was, and gained on pieces that work on top of 20 or more.
const PINNED_LEAST: usize = 12;
/// The fewest items left out of the search of a window, which is searched both with them and without: with one,
/// the windows of the tests took up to half as long again, for little.
const WINDOW_PINNED_LEAST: usize = 2;

/// How many items at the bottom of the stack [`Compact::pinned`] may leave out: values that lie at the same place in
/// `input` and `output`, below all others, once on the stacks at either end, not given by an operation, in a
/// program without tables.
pub(crate) fn pinnable<I: Copy + PartialEq>(
    input: &(Vec<I>, Vec<I>),
    output: &(Vec<I>, Vec<I>),
    repeatable: impl Fn(I) -> bool,
    lines: &[Line<I>],
) -> usize {
    if !lines.iter().all(|l| matches!(l.kind, Kind::Plain | Kind::Raw)) {
        return 0;
    }
    let once = |stacks: &(Vec<I>, Vec<I>), v: I| stacks.0.iter().chain(&stacks.1).filter(|&&x| x == v).count() == 1;
    let given = |v: I| lines.iter().any(|l| l.results.contains(&v));
    let mut k = 0;
    while k < input.0.len().min(output.0.len()) && input.0[k] == output.0[k] {
        let v = input.0[k];
        if repeatable(v) || !once(input, v) || !once(output, v) || given(v) {
            break;
        }
        k += 1;
    }
    k
}

/// What the search counts for the code of a line: raw code at most [`RAW_SEARCHED`] bytes long.
pub(crate) fn searched_code(code: &[u8], kind: Kind, repeatable: bool) -> Vec<u8> {
    match matches!(kind, Kind::Raw | Kind::RawRead(..)) && !repeatable && code.len() > RAW_SEARCHED {
        true => vec![0x61; RAW_SEARCHED],
        false => code.to_vec(),
    }
}

impl Compact {
    /// The program without the items at the bottom of its stack that stay where they are and are only read, as
    /// the search takes it: each such item lies at the same place in the input and the output, below every other
    /// item, once on the stacks at either end; no operation is a table's, and none of them is a value an
    /// operation gives. Each read of one is a copy from where it lies, an operation without operands that runs
    /// wherever its value is wanted ([`Kind::Fetch`]), and the items themselves are never moved. `None` where
    /// there are fewer than `least` such items.
    fn pinned(&self, least: usize) -> Option<Compact> {
        let k = pinnable(&self.input, &self.output, |v: u8| self.repeatable[v as usize], &self.lines);
        if k < least.max(1) {
            return None;
        }
        let mut pinned = self.clone();
        pinned.input.0.drain(..k);
        pinned.output.0.drain(..k);
        for (i, &v) in self.input.0[..k].iter().enumerate() {
            pinned.repeatable[v as usize] = true;
            if !self.lines.iter().any(|l| l.operands.contains(&v)) {
                continue;
            }
            pinned.lines.push(Line {
                code: vec![0x61; 2],
                varops: 0,
                instructions: 2,
                operands: Vec::new(),
                hints: Vec::new(),
                results: vec![v],
                arrangements: vec![Vec::new()],
                consumes: Vec::new(),
                repeatable: true,
                kind: Kind::Fetch((k - 1 - i) as u32),
            });
        }
        Some(pinned)
    }

    /// The moves of a schedule of [`pinned`](Self::pinned) for the whole program: each copy of an item left out
    /// is the copy from where it lies.
    fn unpinned(&self, moves: &[Move]) -> Vec<Move> {
        let mut st = self.start();
        let mut out = Vec::with_capacity(moves.len());
        for &mv in moves {
            match mv {
                Move::Line(i) => {
                    out.push(match self.lines[i as usize].kind {
                        Kind::Fetch(below) => fetched(st.stack.len(), below),
                        _ => mv,
                    });
                    self.run(&mut st, i as usize);
                }
                _ => {
                    out.push(mv);
                    st.shuffle(mv);
                }
            }
        }
        out
    }

    /// The program as the search counts it: raw code cut to [`RAW_SEARCHED`] bytes.
    fn searched(&self) -> Compact {
        let mut searched = self.clone();
        for line in &mut searched.lines {
            line.code = searched_code(&line.code, line.kind, line.repeatable);
        }
        searched
    }

    /// The most items on both stacks while `moves` run: [`Scheduled::peak_items`].
    pub(crate) fn peak(&self, moves: &[Move]) -> usize {
        peak(self.input.0.len() + self.input.1.len(), moves, &self.lines)
    }

    fn start(&self) -> State {
        State { stack: self.input.0.clone(), alt: self.input.1.clone(), done: 0 }
    }

    /// The outputs, with every operation that runs once run.
    fn target(&self) -> Target {
        let once = self.lines.iter().enumerate().filter(|(_, l)| !l.repeatable);
        let done = once.fold(0, |mask, (i, _)| mask | 1 << i);
        let state = State { stack: self.output.0.clone(), alt: self.output.1.clone(), done };
        let values = 0..self.repeatable.len() as u8;
        Target {
            place: values.clone().map(|v| state.stack.iter().rposition(|&o| o == v).map(|p| p as u8)).collect(),
            alt: values.clone().map(|v| state.alt.contains(&v)).collect(),
            alt_only: values.clone().map(|v| state.alt.contains(&v) && !state.stack.contains(&v)).collect(),
            want: values.map(|v| state.stack.iter().chain(&state.alt).filter(|&&o| o == v).count() as u8).collect(),
            state,
        }
    }

    /// The operations that run once and have not, on the way from `st` to the target.
    fn pending<'a>(&'a self, st: &State, target: &Target) -> impl Iterator<Item = (usize, &'a Line)> {
        let mut left = target.state.done & !st.done;
        std::iter::from_fn(move || {
            let i = (left != 0).then(|| left.trailing_zeros() as usize)?;
            left &= left - 1;
            Some((i, &self.lines[i]))
        })
    }

    fn counts(&self, st: &State, target: &Target) -> Counts {
        let (mut copies, mut want) = (vec![0u8; self.repeatable.len()], target.want.clone());
        for &v in st.stack.iter().chain(&st.alt) {
            copies[v as usize] += 1;
        }
        for (_, line) in self.pending(st, target) {
            for &(v, k) in &line.consumes {
                want[v as usize] += k;
            }
        }
        // an operand it leaves in place must still be there
        for (_, line) in self.pending(st, target) {
            for &v in &line.operands {
                want[v as usize] = want[v as usize].max(1);
            }
        }
        Counts { copies, want }
    }

    /// The rank of a state among those of the same size: lower is nearer to the target.
    fn rank(&self, st: &State, c: &Counts, target: &Target, weights: (u32, u32)) -> u32 {
        // the bytes of the operations still to run
        let mut h: u32 = self.pending(st, target).map(|(_, l)| UNIT * l.code.len() as u32).sum();
        for line in self.lines.iter().filter(|l| l.repeatable) {
            let v = line.results[0] as usize;
            h += UNIT * (line.code.len() as u32) * c.want[v].saturating_sub(c.copies[v]) as u32;
        }
        // half a byte per copy to make or to drop
        for v in 0..self.repeatable.len() {
            let (copies, want) = (c.copies[v] as u32, c.want[v] as u32);
            if want > copies.max(1) && !self.repeatable[v] {
                h += UNIT / 2 * (want - copies.max(1));
            }
            if copies > want {
                h += UNIT / 2 * (copies - want);
            }
        }
        // outputs in the wrong order
        let placed: Vec<u8> = st.stack.iter().filter_map(|&v| target.place[v as usize]).collect();
        for (i, a) in placed.iter().enumerate() {
            h += weights.0 * placed[..i].iter().filter(|&b| b > a).count() as u32;
        }
        // when each item is due: at the first operation still to run that takes it, else at its place among the
        // outputs, the top one first
        let mut due = vec![u32::MAX; self.repeatable.len()];
        for (i, line) in self.pending(st, target) {
            for &v in &line.operands {
                due[v as usize] = due[v as usize].min(i as u32);
            }
        }
        let outputs = target.state.stack.len() as u32;
        let when = |v: u8| match (due[v as usize], target.place[v as usize]) {
            (u32::MAX, place) => place.map(|p| 1000 + outputs - p as u32),
            (d, _) => Some(d),
        };
        // the items outside the longest run that is due top first will have to move
        let dues: Vec<u32> = st.stack.iter().filter_map(|&v| when(v)).collect();
        let mut run: Vec<u32> = Vec::new();
        for &d in dues.iter().rev() {
            let at = run.partition_point(|&t| t <= d);
            if at == run.len() {
                run.push(d);
            } else {
                run[at] = d;
            }
        }
        h += weights.1 * (dues.len() - run.len()) as u32;
        // items on the wrong stack
        let for_alt = |v: &&u8| target.alt_only[**v as usize] && c.want[**v as usize] == 1;
        h += UNIT / 2 * st.stack.iter().filter(for_alt).count() as u32;
        h += UNIT / 2 * st.alt.iter().filter(|&&v| !target.alt[v as usize]).count() as u32;
        h + st.alt.len() as u32
    }

    /// Every state one move away, with the bytes the move takes.
    fn moves(&self, st: &State, c: &Counts, target: &Target, out: &mut Vec<(usize, Move, State)>) {
        let stk = &st.stack;
        let n = stk.len();
        let left = target.state.done & !st.done;
        for (i, line) in self.lines.iter().enumerate() {
            let k = line.operands.len();
            if k > n || !(line.repeatable || left >> i & 1 == 1) {
                continue;
            }
            if line.repeatable && !c.room(&line.results) {
                continue;
            }
            // the last copy of a value stays until nothing else wants it
            let strands = |&(v, taken): &(u8, u8)| {
                c.copies[v as usize] == taken && c.want[v as usize] > taken && !self.repeatable[v as usize]
            };
            if !line.arrangements.iter().any(|a| stk[n - k..] == a[..]) || line.consumes.iter().any(strands) {
                continue;
            }
            let mut next = st.clone();
            self.run(&mut next, i);
            let bytes = match line.kind {
                Kind::Fetch(below) => move_bytes(fetched(n, below)),
                _ => line.code.len(),
            };
            out.push((bytes, Move::Line(i as u32), next));
        }
        let top = |count: usize| &stk[n - count..];
        let mut shuffle = |bytes: usize, mv: Move| {
            let mut next = st.clone();
            next.shuffle(mv);
            out.push((bytes, mv, next));
        };
        let mut op = |allowed: bool, opcode: u8| {
            if allowed {
                shuffle(1, Move::Op(opcode));
            }
        };
        op(!st.alt.is_empty(), OP_FROMALTSTACK);
        if n >= 1 {
            op(c.room(top(1)), OP_DUP);
            op(c.surplus(top(1)), OP_DROP);
            op(true, OP_TOALTSTACK);
        }
        if n >= 2 {
            op(c.room(&stk[n - 2..n - 1]), OP_OVER);
            op(c.surplus(&stk[n - 2..n - 1]), OP_NIP);
            op(stk[n - 1] != stk[n - 2], OP_SWAP);
            op(c.room(top(1)), OP_TUCK);
            op(c.room(top(2)), OP_2DUP);
            op(c.surplus(top(2)), OP_2DROP);
        }
        if n >= 3 {
            op(true, OP_ROT);
            op(c.room(top(3)), OP_3DUP);
        }
        if n >= 4 {
            op(true, OP_2SWAP);
            op(c.room(&stk[n - 4..n - 2]), OP_2OVER);
        }
        op(n >= 6, OP_2ROT);
        for d in 2..n.min(256) {
            let bytes = minimal_push(d as u64).len() + 1;
            if c.room(&[stk[n - 1 - d]]) {
                shuffle(bytes, Move::Pick(d as u32));
            }
            if d > 2 {
                shuffle(bytes, Move::Roll(d as u32));
            }
        }
    }

    /// The varops of a move from `st`, by BIP 440: what the operations themselves cost is the same in every
    /// schedule, and counts 300 for each instruction.
    fn price(&self, st: &State, mv: Move) -> u64 {
        let (stk, n) = (&st.stack, st.stack.len());
        match mv {
            Move::Line(i) => match self.lines[i as usize].kind {
                Kind::Fetch(below) => {
                    let v = self.lines[i as usize].results[0];
                    shuffle_varops(fetched(n, below), |_| write(self.spans[v as usize]))
                }
                _ => self.lines[i as usize].varops,
            },
            _ => shuffle_varops(mv, |depth| write(self.spans[stk[n - 1 - depth] as usize])),
        }
    }

    /// The instructions of a move.
    fn instructions(&self, mv: Move) -> u64 {
        match mv {
            Move::Line(i) => self.lines[i as usize].instructions,
            Move::Pick(_) | Move::Roll(_) => 2,
            Move::Op(_) => 1,
        }
    }

    /// The varops of the copies, moves and pushes of `moves` from the start, with `substituted` more for each of
    /// their instructions.
    pub(crate) fn varops(&self, moves: &[Move], substituted: u64) -> u64 {
        let mut st = self.start();
        let mut total = 0;
        for &mv in moves {
            let charged = self.price(&st, mv) + substituted * self.instructions(mv);
            match mv {
                Move::Line(i) => {
                    total += if self.lines[i as usize].repeatable { charged } else { 0 };
                    self.run(&mut st, i as usize);
                }
                _ => {
                    total += charged;
                    st.shuffle(mv);
                }
            }
        }
        total
    }

    /// Moves for the program that cost less than `moves` by `cost`, the objective first and then the other, if
    /// the search finds them at `beam`.
    pub(crate) fn improve(&self, moves: &[Move], beam: usize, cost: Cost, substituted: u64) -> Option<Vec<Move>> {
        let measure = |moves: &[Move]| {
            let (bytes, varops) = (self.code(moves).len() as u64, self.varops(moves, substituted));
            match cost {
                Cost::Bytes => (bytes, varops),
                Cost::Varops => (varops, bytes),
            }
        };
        let had = measure(moves);
        // what the search counts besides the moves: each operation, once; and one more, for a script as costly
        // that is cheaper by the other measure
        let once = self.lines.iter().filter(|l| !l.repeatable);
        let operations: u64 = once.map(|l| l.varops + substituted * l.instructions).sum();
        let limit = |searched: Cost| match searched {
            Cost::Bytes => self.code(moves).len() as u64 + 1,
            Cost::Varops => self.varops(moves, substituted) + operations + 1,
        };
        // for the fewest varops, the searches by bytes too, and by varops with the second ranking only: the first
        // found nothing more on generated programs, in half of the time
        let by_varops = (cost == Cost::Varops).then_some((RANKINGS[1], Cost::Varops));
        let configs: Vec<_> = by_varops.into_iter().chain(RANKINGS.iter().map(|&w| (w, Cost::Bytes))).collect();
        // as it is, and with the items in place at the bottom of its frame left out, where there are some
        let pinned = self.pinned(WINDOW_PINNED_LEAST);
        let programs = std::iter::once(self).chain(pinned.as_ref());
        let found = programs.flat_map(|p| {
            let (start, target) = (p.start(), p.target());
            let searched = configs.iter().filter_map(move |&(w, c)| {
                match p.search(&start, &target, beam, w, c, substituted, limit(c), u64::MAX) {
                    Searched::Found(moves) if !std::ptr::eq(p, self) => Some(p.unpinned(&moves)),
                    Searched::Found(moves) => Some(moves),
                    _ => None,
                }
            });
            searched.collect::<Vec<_>>()
        });
        let cheaper = found.map(|m| (measure(&m), m)).filter(|f| f.0 < had);
        cheaper.min_by_key(|f| f.0).map(|f| f.1)
    }

    /// The moves of the cheapest script found from `start` to the target that costs less than `limit`, keeping
    /// `beam` states per size: per byte, or per 300 varops. The search stops once it has tried more than `work`
    /// moves.
    #[allow(clippy::too_many_arguments)]
    fn search(
        &self,
        start: &State,
        target: &Target,
        beam: usize,
        weights: (u32, u32),
        cost: Cost,
        substituted: u64,
        limit: u64,
        work: u64,
    ) -> Searched {
        let fingerprint = |st: &State| {
            let mut h = DefaultHasher::new();
            st.hash(&mut h);
            h.finish()
        };
        // what a state cost, the objective first; and the layer it is searched in, which every move leaves
        let spent = |(p, s): (u64, u64), bytes: usize, varops: u64| match cost {
            Cost::Bytes => (p + bytes as u64, s + varops),
            Cost::Varops => (p + varops, s + bytes as u64),
        };
        let layer_of = |(p, _): (u64, u64)| match cost {
            Cost::Bytes => p as usize,
            Cost::Varops => (p / BASE) as usize,
        };
        // the least each state was reached with, by fingerprint
        let mut best: Fingerprinted<(u64, u64)> = Fingerprinted::default();
        best.insert(fingerprint(start), (0, 0));
        // per layer, the states reached in it by fingerprint, each with the state it came from, the move and what
        // it cost
        type Reached = (u32, Move, (u64, u64));
        // a state with its rank, what it cost, its counts and where it came from
        type Ranked = (u32, (u64, u64), State, Counts, (u32, Move));
        let mut first = Fingerprinted::default();
        first.insert(fingerprint(start), (start.clone(), (u32::MAX, Move::Op(0), (0, 0))));
        let mut layers: Vec<Fingerprinted<(State, Reached)>> = vec![first];
        let mut expanded: Vec<(u32, Move)> = Vec::new();
        let mut next = Vec::new();
        let (mut g, mut tried) = (0, 0);
        let end = fingerprint(&target.state);
        while g < layers.len() && g <= layer_of((limit, 0)) {
            let layer = std::mem::take(&mut layers[g]);
            if let Some(&(_, (mut from, mv, _))) = layer.get(&end).filter(|(st, _)| *st == target.state) {
                let mut moves = vec![mv];
                while from != u32::MAX {
                    moves.push(expanded[from as usize].1);
                    from = expanded[from as usize].0;
                }
                moves.pop();
                moves.reverse();
                return Searched::Found(moves);
            }
            let mut items: Vec<Ranked> = layer
                .into_iter()
                .filter(|(f, (_, reached))| best[f] == reached.2)
                .map(|(_, (st, (from, mv, cost)))| {
                    let c = self.counts(&st, target);
                    (self.rank(&st, &c, target, weights), cost, st, c, (from, mv))
                })
                .collect();
            items.sort_unstable_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
            items.truncate(beam);
            for (_, cost, st, c, from) in items {
                let id = expanded.len() as u32;
                expanded.push(from);
                self.moves(&st, &c, target, &mut next);
                tried += next.len() as u64;
                if tried > work {
                    return Searched::Stopped;
                }
                for (bytes, mv, nx) in next.drain(..) {
                    let reached = spent(cost, bytes, self.price(&st, mv) + substituted * self.instructions(mv));
                    let f = fingerprint(&nx);
                    let seen = best.entry(f).or_insert((u64::MAX, u64::MAX));
                    if reached < *seen && reached.0 < limit {
                        *seen = reached;
                        let at = layer_of(reached);
                        if layers.len() <= at {
                            layers.resize_with(at + 1, Fingerprinted::default);
                        }
                        layers[at].insert(f, (nx, (id, mv, reached)));
                    }
                }
            }
            g += 1;
        }
        Searched::Nothing
    }

    /// The schedule that runs the operations as written: each operand is fetched with a copy or a move, and the
    /// outputs are put in place at the end.
    pub(crate) fn plain(&self) -> Vec<Move> {
        let target = self.target();
        let mut st = self.start();
        let mut moves = Vec::new();
        // the copies of `v` there must be before line `from`, with the lines run as written: what they and the
        // outputs take, and one more where a line reads a value that the lines before it have used up
        let needed = |from: usize, v: u8| {
            let (mut taken, mut most) = (0, 0);
            for line in self.lines[from..].iter().filter(|l| !l.repeatable) {
                let reads = line.operands.iter().filter(|&&o| o == v).count();
                most = most.max(taken + reads);
                taken += line.consumes.iter().find(|c| c.0 == v).map_or(0, |c| c.1 as usize);
            }
            let outputs = self.output.0.iter().chain(&self.output.1).filter(|&&o| o == v).count();
            most.max(taken + outputs)
        };
        for i in (0..self.lines.len()).filter(|&i| !self.lines[i].repeatable) {
            // what it takes from the altstack first: popped later, it would bury the operands already placed
            while self.lines[i].operands.iter().any(|v| st.alt.contains(v) && !st.stack.contains(v)) {
                shuffle(&mut st, &mut moves, Some(Move::Op(OP_FROMALTSTACK)));
            }
            for (placed, &v) in self.lines[i].operands.iter().enumerate() {
                self.fetch(&mut st, &mut moves, v, placed, needed(i, v));
            }
            self.run(&mut st, i);
            moves.push(Move::Line(i as u32));
        }
        // everything onto the stack, then what is not wanted off it
        while !st.alt.is_empty() {
            shuffle(&mut st, &mut moves, Some(Move::Op(OP_FROMALTSTACK)));
        }
        loop {
            let c = self.counts(&st, &target);
            let Some(at) = st.stack.iter().position(|&v| c.surplus(&[v])) else { break };
            let depth = st.stack.len() - 1 - at;
            shuffle(&mut st, &mut moves, roll(depth));
            shuffle(&mut st, &mut moves, Some(Move::Op(OP_DROP)));
        }
        // the outputs in order: the altstack's first
        let (stack, alt) = &self.output;
        for (k, &v) in alt.iter().chain(stack).enumerate() {
            self.fetch(&mut st, &mut moves, v, k.saturating_sub(alt.len()), needed(self.lines.len(), v));
            if k < alt.len() {
                shuffle(&mut st, &mut moves, Some(Move::Op(OP_TOALTSTACK)));
            }
        }
        moves
    }

    /// Brings `v` to the top, leaving the top `placed` items in place below it: a copy if `wanted` copies are more
    /// than there are, else a move.
    fn fetch(&self, st: &mut State, moves: &mut Vec<Move>, v: u8, placed: usize, wanted: usize) {
        let n = st.stack.len();
        let short = st.stack.iter().chain(&st.alt).filter(|&&x| x == v).count() < wanted;
        if let Some(at) = st.stack[..n - placed].iter().rposition(|&x| x == v) {
            shuffle(st, moves, if short { Some(pick(n - 1 - at)) } else { roll(n - 1 - at) });
        } else if let Some(at) = st.stack.iter().rposition(|&x| x == v) {
            shuffle(st, moves, Some(pick(n - 1 - at)));
        } else if let Some(line) = self.lines.iter().position(|l| l.repeatable && l.results[0] == v) {
            self.run(st, line);
            moves.push(Move::Line(line as u32));
        } else {
            unreachable!("the plain schedule takes a value from the altstack before it fetches it");
        }
    }

    /// Runs operation `i` on a state that has its operands on top.
    fn run(&self, st: &mut State, i: usize) {
        let line = &self.lines[i];
        st.stack.truncate(st.stack.len() - line.operands.len());
        st.stack.extend(&line.results);
        if !line.repeatable {
            st.done |= 1 << i;
        }
    }

    pub(crate) fn code(&self, moves: &[Move]) -> Vec<u8> {
        emit(moves, |i| &self.lines[i as usize].code)
    }
}

/// Applies a copy or a move, if there is one, and records it.
fn shuffle(st: &mut State, moves: &mut Vec<Move>, mv: Option<Move>) {
    if let Some(mv) = mv {
        st.shuffle(mv);
        moves.push(mv);
    }
}

/// The move that copies the item `depth` below the top to the top.
pub(crate) fn pick(depth: usize) -> Move {
    match depth {
        0 => Move::Op(OP_DUP),
        1 => Move::Op(OP_OVER),
        d => Move::Pick(d as u32),
    }
}

/// The move that brings the item `depth` below the top to the top; none for the top itself.
pub(crate) fn roll(depth: usize) -> Option<Move> {
    match depth {
        0 => None,
        1 => Some(Move::Op(OP_SWAP)),
        2 => Some(Move::Op(OP_ROT)),
        d => Some(Move::Roll(d as u32)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Programs whose values all have one length, so that the varops priced are the ones charged.
    const SIZED: [&str; 3] = [
        "in a:8 b:32 c:1 d:20 e:40\nout e a b d c a e b\n",
        "in a:8 b:32 c:32 k:16\nout y k a\nt = b c a : CAT CAT\nh = t k : CAT SHA256\ny = h b : CAT\n",
        "in a:8 b:32 c:32 d:40\nout r d | a\ns = a b : CAT\nu = s c : CAT SHA256\nv = u a d : CAT CAT\n\
         r = v b u : CAT CAT\n",
    ];

    fn witness(program: &Program) -> Vec<Vec<u8>> {
        let compact = program.compact.as_deref().unwrap();
        let bytes = |v: &u8| compact.spans[*v as usize] as usize;
        compact.input.0.iter().map(|v| vec![0x5a; bytes(v)]).collect()
    }

    /// Of the two costs, each schedule is the better at its own.
    #[test]
    fn schedules_for_bytes_or_varops() {
        for text in SIZED {
            let program = Program::parse(text).unwrap();
            let bytes = schedule_for(&program, &DEFAULT_BEAMS, Cost::Bytes).unwrap();
            let varops = schedule_for(&program, &DEFAULT_BEAMS, Cost::Varops).unwrap();
            let compact = program.compact.as_deref().unwrap();
            let plain = compact.plain();
            assert!(bytes.script.len() <= varops.script.len() && varops.varops <= bytes.varops, "{text}");
            assert!(varops.varops <= compact.varops(&plain, 0), "{text}");
            assert_eq!(schedule(&program, &DEFAULT_BEAMS).unwrap(), bytes);
        }
    }

    /// The varops the search prices the copies, moves and pushes at are the ones Bitcoin Core charges: two
    /// schedules of a program differ by as many varops there as here.
    #[test]
    #[ignore = "needs GSR_BITCOIN_UTIL"]
    fn consensus_charges_the_varops_priced() {
        let core = crate::evalscript::Core::new();
        for text in SIZED {
            let program = Program::parse(text).unwrap();
            let stack = witness(&program);
            let compact = program.compact.as_deref().unwrap();
            let plain = compact.plain();
            let schedules = [
                (compact.code(&plain), compact.varops(&plain, 0)),
                schedule_for(&program, &DEFAULT_BEAMS, Cost::Bytes).map(|s| (s.script, s.varops)).unwrap(),
                schedule_for(&program, &DEFAULT_BEAMS, Cost::Varops).map(|s| (s.script, s.varops)).unwrap(),
            ];
            let charged: Vec<u64> = schedules.iter().map(|(s, _)| core.varops(s, &stack).expect("it runs")).collect();
            for (k, (script, priced)) in schedules.iter().enumerate() {
                assert_eq!(
                    charged[k] as i64 - charged[0] as i64,
                    *priced as i64 - schedules[0].1 as i64,
                    "{text}: {}",
                    text_of(script)
                );
            }
        }
    }

    fn text_of(script: &[u8]) -> String {
        text(script)
    }
}
