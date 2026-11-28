//! Stack scheduling for programs of any length: [`schedule_greedy`], in about linear time.
//!
//! The operations are cut into trees: an operation whose one result is read once, by one operation, runs right
//! before that operation, so that its result lands where the operand goes (the treegraphs of Park et al., 2011).
//! A chain of first operands is cut where it would wait for what comes later ([`cut_chains`]). The trees run in
//! one of three orders, each forward over the stack: as written; as written, but first a tree that takes the last
//! copy of an item near the top; and the tree whose operands are cheapest to bring to the top (the greedy of
//! SuperStack, Albert et al., 2024). Each operand is copied while other operations still read it and moved at its
//! last read; a value nothing reads any more is dropped when it is one of the top two items, and the rest at the
//! end. The cheapest of the orders and of the plain schedule is kept and checked with [`Program::verify`].

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use crate::symbolic::Reading;

use crate::schedule::{
    emit, move_bytes, offset, offset_varops, peak, pick, roll, shuffle_items, shuffle_varops, write, Cost, Kind,
    Limits, Line, Move, Program, Scheduled, OP_2DROP, OP_2DUP, OP_2OVER, OP_2ROT, OP_2SWAP, OP_3DUP, OP_DROP, OP_DUP,
    OP_FROMALTSTACK, OP_NIP, OP_OVER, OP_PICK, OP_ROT, OP_SWAP, OP_TOALTSTACK, OP_TUCK,
};

/// No operation, or no value.
const NONE: u32 = u32::MAX;
/// How many items from the top the greedy looks at for the next tree, how many readers of each it considers, and
/// how many trees of the written order: the candidates of a step are at most `TOP * READERS + WRITTEN`.
const TOP: usize = 4;
const READERS: usize = 6;
const WRITTEN: usize = 2;
/// How deep the greedy looks for the operands of a candidate, and how many of them it prices.
const NEAR: usize = 64;
const PRICED: usize = 4;

/// A program with values and operations as indices of any size: what [`schedule_greedy`] and the wide plain
/// schedule work on. Every program without branches has it.
#[derive(Clone)]
pub(crate) struct Wide {
    pub(crate) input: (Vec<u32>, Vec<u32>),
    pub(crate) output: (Vec<u32>, Vec<u32>),
    pub(crate) lines: Vec<Line<u32>>,
    /// Per value: whether a repeatable operation gives it.
    pub(crate) repeatable: Vec<bool>,
    /// Per value: the bytes of the 64-bit words that hold it, at most, for its varops.
    pub(crate) spans: Vec<u64>,
    /// The hints not placed yet, in the order declared: the last altstack inputs, which the greedy takes off
    /// in whatever order it reads them.
    pub(crate) hints: Vec<u32>,
    /// The length of each table.
    pub(crate) tables: Vec<usize>,
    /// The code of each raw operation that reads a table, by `k`.
    pub(crate) readings: Vec<Arc<Reading>>,
}

/// Finds stack code for `program` of any length, for the least `cost`, in about linear time: 100,000 operations
/// take well under a second. It runs trees of operations in three orders, each for either cost, fetches each
/// operand with the cheapest copy or move, and keeps the cheapest of those and of the plain schedule (the
/// operations as written, each operand copied while it is read again and moved at its last read). The result is
/// never worse than the plain schedule by `cost`, and often worse than the search of [`schedule`](crate::schedule):
/// a level of a Merkle path takes 12 bytes, the search 10 and the plain schedule 18.
///
/// `plain_bytes` is the size of the plain schedule and `tried` is empty. Fails for a program with branches,
/// or if the result does not pass [`Program::verify`], which would be an error of this
/// function.
pub fn schedule_greedy(program: &Program, cost: Cost) -> Result<Scheduled, String> {
    schedule_greedy_within(program, cost, Limits::default())
}

/// [`schedule_greedy`] keeping to `limits`: of the schedules it compares, the cheapest that keeps to them, or if
/// none does, the one with the fewest items at its peak ([`Scheduled::peak_items`]).
pub fn schedule_greedy_within(program: &Program, cost: Cost, limits: Limits) -> Result<Scheduled, String> {
    let max = limits.max_items;
    if program.unplaced() {
        return crate::hints::schedule_hinted(program, &[], cost, 0, true, max).map(|(found, _, _)| found);
    }
    let wide = program.wide()?;
    let best = greedy_within(wide, cost, 0, max);
    let script = wide.code(&best);
    program.verify(&script).map_err(|e| format!("internal error, the greedy schedule is wrong: {e}"))?;
    Ok(Scheduled {
        varops: wide.varops(&best, 0),
        script,
        plain_bytes: wide.code(&wide.plain()).len(),
        tried: Vec::new(),
        hints: program.queue().to_vec(),
        peak_items: wide.peak(&best),
    })
}

/// How a schedule with `items` at its peak stands to `max`: under it it is as good as any, over it the fewer the
/// better.
pub(crate) fn over(items: impl FnOnce() -> usize, max: Option<usize>) -> (bool, usize) {
    match max.map(|max| (items(), max)) {
        Some((items, max)) if items > max => (true, items),
        _ => (false, 0),
    }
}

/// For a program whose hints are not placed: the moves of the greedy schedule in each order for either cost,
/// each with the hints in the order it reads them, which is the order to place them in for those moves.
pub(crate) fn greedy_reading(wide: &Wide) -> Vec<(Vec<Move>, Vec<u32>)> {
    let trees = Trees::new(wide);
    std::thread::scope(|s| {
        let trees = &trees;
        let runs: Vec<_> = [Cost::Bytes, Cost::Varops]
            .into_iter()
            .flat_map(|each| ORDERS.map(|order| s.spawn(move || Greedy::new(wide, trees, each).run_reading(order))))
            .collect();
        runs.into_iter().map(|run| run.join().expect("greedy thread panicked")).collect()
    })
}

/// The moves of the cheapest greedy schedule of `wide` by `cost`, or of the plain one, with `substituted` varops
/// more for each instruction.
#[cfg(test)]
pub(crate) fn greedy(wide: &Wide, cost: Cost, substituted: u64) -> Vec<Move> {
    greedy_within(wide, cost, substituted, None)
}

/// [`greedy`], preferring the schedules that keep to `max` items, else the one with the fewest.
pub(crate) fn greedy_within(wide: &Wide, cost: Cost, substituted: u64, max: Option<usize>) -> Vec<Move> {
    let trees = Trees::new(wide);
    // every order for either cost: what is cheapest by the one is sometimes cheapest by the other
    let found: Vec<Vec<Move>> = std::thread::scope(|s| {
        let trees = &trees;
        let runs: Vec<_> = [Cost::Bytes, Cost::Varops]
            .into_iter()
            .flat_map(|each| ORDERS.map(|order| s.spawn(move || Greedy::new(wide, trees, each).run(order))))
            .collect();
        runs.into_iter().map(|run| run.join().expect("greedy thread panicked")).collect()
    });
    let measure = |moves: &[Move]| wide.measure(moves, cost, substituted);
    let key = |moves: &Vec<Move>| (over(|| wide.peak(moves), max), measure(moves));
    found.into_iter().chain([wide.plain()]).min_by_key(key).expect("a schedule")
}

impl Wide {
    fn values(&self) -> usize {
        self.repeatable.len()
    }

    /// The most items on both stacks while `moves` run: [`Scheduled::peak_items`].
    pub(crate) fn peak(&self, moves: &[Move]) -> usize {
        peak(self.input.0.len() + self.input.1.len(), moves, &self.lines)
    }

    pub(crate) fn code(&self, moves: &[Move]) -> Vec<u8> {
        match self.tables.is_empty() {
            true => emit(moves, |i| &self.lines[i as usize].code),
            false => self.code_from(&mut Run::new(self), moves),
        }
    }

    /// The code of operation `i`, a read of a table or raw instructions that read one, where `k` items lie
    /// between the table and its index or deepest operand.
    pub(crate) fn read_code(&self, i: u32, k: usize) -> Vec<u8> {
        let line = &self.lines[i as usize];
        match line.kind {
            Kind::RawRead(_, r) => self.readings[r as usize].bytes(k).to_vec(),
            _ => [&line.code[..], &offset(k), &[OP_PICK]].concat(),
        }
    }

    /// What operation `i`, which reads a table, costs more for `k` than for none: bytes and varops.
    fn read_extra(&self, i: u32, k: usize) -> (u64, u64) {
        match self.lines[i as usize].kind {
            Kind::RawRead(_, r) => {
                let reading = &self.readings[r as usize];
                ((reading.bytes(k).len() as u64).saturating_sub(reading.bytes(0).len() as u64), 0)
            }
            _ => (offset(k).len() as u64, offset_varops(k, 0)),
        }
    }

    /// The script of `moves` run from `run`: each read of a table with the `<k> OP_ADD` that reaches the table
    /// from where its index is.
    pub(crate) fn code_from(&self, run: &mut Run, moves: &[Move]) -> Vec<u8> {
        let mut out = Vec::new();
        for &mv in moves {
            match (mv, run.apply(self, mv)) {
                (Move::Line(i), Some(k)) => out.extend(self.read_code(i, k)),
                _ => out.extend(emit(&[mv], |i| &self.lines[i as usize].code)),
            }
        }
        out
    }

    /// The varops of the copies, moves and pushes of `moves`, with `substituted` more for each of their
    /// instructions, as `Compact::varops` counts them; and of the `<k> OP_ADD` of each read of a table.
    pub(crate) fn varops(&self, moves: &[Move], substituted: u64) -> u64 {
        self.varops_from(&mut Run::new(self), moves, substituted)
    }

    /// [`varops`](Self::varops) of `moves` run from `run`.
    pub(crate) fn varops_from(&self, run: &mut Run, moves: &[Move], substituted: u64) -> u64 {
        let mut total = 0;
        for &mv in moves {
            match mv {
                Move::Line(i) => {
                    let line = &self.lines[i as usize];
                    total += if line.repeatable { line.varops + substituted * line.instructions } else { 0 };
                }
                _ => {
                    let (stack, n) = (&run.stack, run.stack.len());
                    total += shuffle_varops(mv, |depth| write(self.spans[stack[n - 1 - depth] as usize]));
                    total += substituted * if matches!(mv, Move::Op(_)) { 1 } else { 2 };
                }
            }
            if let (Some(k), Move::Line(i)) = (run.apply(self, mv), mv) {
                if let Kind::Read(_) = self.lines[i as usize].kind {
                    total += offset_varops(k, substituted);
                }
            }
        }
        total
    }

    /// What `moves` cost, `cost` first and the other second.
    pub(crate) fn measure(&self, moves: &[Move], cost: Cost, substituted: u64) -> (u64, u64) {
        self.measure_from(&Run::new(self), moves, cost, substituted)
    }

    /// [`measure`](Self::measure) of `moves` run from `run`.
    pub(crate) fn measure_from(&self, run: &Run, moves: &[Move], cost: Cost, substituted: u64) -> (u64, u64) {
        let bytes = match self.tables.is_empty() {
            true => self.code(moves).len() as u64,
            false => self.code_from(&mut run.clone(), moves).len() as u64,
        };
        let varops = self.varops_from(&mut run.clone(), moves, substituted);
        match cost {
            Cost::Bytes => (bytes, varops),
            Cost::Varops => (varops, bytes),
        }
    }

    /// Per table: its reads.
    pub(crate) fn reads(&self) -> Vec<u32> {
        let mut reads = vec![0; self.tables.len()];
        for line in &self.lines {
            if let Some(t) = line.kind.reads() {
                reads[t as usize] += 1;
            }
        }
        reads
    }

    /// Per value: the copies the outputs want, on both stacks.
    fn outputs(&self) -> Vec<u32> {
        let mut outputs = vec![0; self.values()];
        for &v in self.output.0.iter().chain(&self.output.1) {
            outputs[v as usize] += 1;
        }
        outputs
    }

    /// Per value: the first repeatable operation that gives it, or `NONE`.
    pub(crate) fn pushes(&self) -> Vec<u32> {
        let mut pushes = vec![NONE; self.values()];
        for (i, line) in self.lines.iter().enumerate().rev().filter(|(_, l)| l.repeatable) {
            pushes[line.results[0] as usize] = i as u32;
        }
        pushes
    }

    /// The schedule that runs the operations as written: each operand is fetched with a copy or a move, and the
    /// outputs are put in place at the end. The same moves as `Program::plain`, in linear time but for the
    /// searches of the stack.
    pub(crate) fn plain(&self) -> Vec<Move> {
        let (outputs, pushes) = (self.outputs(), self.pushes());
        let needed = self.needed(&outputs);
        let mut st = Stacks::new(self);
        for (i, line) in self.lines.iter().enumerate().filter(|(_, l)| !l.repeatable) {
            // what it takes from the altstack first: popped later, it would bury the operands already placed
            while line.operands.iter().any(|&v| st.on_alt[v as usize] > 0 && st.on_stack(v) == 0) {
                st.apply(Move::Op(OP_FROMALTSTACK));
            }
            for (placed, &v) in line.operands.iter().enumerate() {
                st.fetch_plain(v, placed, needed[i][placed], pushes[v as usize]);
            }
            st.restore_hints(i as u32);
            st.apply(Move::Line(i as u32));
        }
        // everything onto the stack, then what is not wanted off it, the lowest first
        while !st.alt.is_empty() {
            st.apply(Move::Op(OP_FROMALTSTACK));
        }
        let mut at = 0;
        while at < st.stack.len() {
            let v = st.stack[at] as usize;
            if st.copies[v] > outputs[v] {
                st.apply_some(roll(st.stack.len() - 1 - at));
                st.apply(Move::Op(OP_DROP));
            } else {
                at += 1;
            }
        }
        // the outputs in order: the altstack's first
        let (stack, alt) = &self.output;
        for (k, &v) in alt.iter().chain(stack).enumerate() {
            st.fetch_plain(v, k.saturating_sub(alt.len()), outputs[v as usize], pushes[v as usize]);
            if k < alt.len() {
                st.apply(Move::Op(OP_TOALTSTACK));
            }
        }
        st.moves
    }

    /// Per operation that runs once, and per operand: the copies of it there must be before the operation, with
    /// the operations run as written. What they and the outputs take, and one more where an operation reads a
    /// value that the ones before it have used up: from the last operation back, the copies before one are the
    /// most of what it reads and of what it consumes and the copies after it.
    fn needed(&self, outputs: &[u32]) -> Vec<Vec<u32>> {
        let mut after = outputs.to_vec();
        let mut needed = vec![Vec::new(); self.lines.len()];
        for (i, line) in self.lines.iter().enumerate().rev().filter(|(_, l)| !l.repeatable) {
            let mut here: Vec<(u32, u32)> = Vec::new();
            for &v in &line.operands {
                if here.iter().all(|h| h.0 != v) {
                    let reads = line.operands.iter().filter(|&&o| o == v).count() as u32;
                    let consumes = line.consumes.iter().find(|c| c.0 == v).map_or(0, |c| c.1);
                    here.push((v, reads.max(consumes + after[v as usize])));
                }
            }
            for &(v, before) in &here {
                after[v as usize] = before;
            }
            needed[i] = line.operands.iter().map(|v| here.iter().find(|h| h.0 == *v).expect("an operand").1).collect();
        }
        needed
    }
}

/// The stacks as the moves of a [`Wide`] program run, with the table each item is pinned in (`NONE` for none):
/// where a read of a table finds it.
#[derive(Clone)]
pub(crate) struct Run {
    pub(crate) stack: Vec<u32>,
    pub(crate) alt: Vec<u32>,
    pub(crate) pins: Vec<u32>,
    alt_pins: Vec<u32>,
    /// Per table: the reads still to run.
    left: Vec<u32>,
}

impl Run {
    pub(crate) fn new(wide: &Wide) -> Run {
        let (stack, alt) = wide.input.clone();
        Run { pins: vec![NONE; stack.len()], alt_pins: vec![NONE; alt.len()], stack, alt, left: wide.reads() }
    }

    /// Applies `mv`. For a read of a table, returns the items between its index and the table: the `k` of its
    /// `<k> OP_ADD`. A table is pinned where its pin finds the entries, and its items are ordinary again after
    /// its last read; a copy of a pinned item is not pinned.
    pub(crate) fn apply(&mut self, wide: &Wide, mv: Move) -> Option<usize> {
        let n = self.stack.len();
        let Move::Line(i) = mv else {
            shuffle_items(&mut self.stack, &mut self.alt, mv);
            shuffle_items(&mut self.pins, &mut self.alt_pins, mv);
            match mv {
                Move::Pick(_) | Move::Op(OP_DUP | OP_OVER | OP_2DUP | OP_3DUP | OP_2OVER) => self.pins[n..].fill(NONE),
                Move::Op(OP_TUCK) => self.pins[n - 2] = NONE,
                _ => {}
            }
            return None;
        };
        let line = &wide.lines[i as usize];
        if let Kind::Pin(t) = line.kind {
            let base = pin_base(&self.stack, &self.pins, &line.operands).expect("the entries of a table");
            self.pins[base..base + line.operands.len()].fill(t);
            self.read(t, 0);
            return None;
        }
        let base = n - line.operands.len();
        let k = match line.kind.reads() {
            Some(t) => {
                let top = self.pins.iter().rposition(|&p| p == t).expect("a table is pinned before it is read");
                Some(base - 1 - top)
            }
            _ => None,
        };
        self.stack.truncate(base);
        self.pins.truncate(base);
        self.alt.truncate(self.alt.len() - line.hints.len());
        self.alt_pins.truncate(self.alt.len());
        self.stack.extend(&line.results);
        self.pins.resize(self.stack.len(), NONE);
        if let Some(t) = line.kind.reads() {
            self.read(t, 1);
        }
        k
    }

    /// Counts `reads` reads of table `t`, and releases its items if none is left.
    fn read(&mut self, t: u32, reads: u32) {
        self.left[t as usize] -= reads;
        if self.left[t as usize] == 0 {
            for p in self.pins.iter_mut().chain(&mut self.alt_pins).filter(|p| **p == t) {
                *p = NONE;
            }
        }
    }
}

/// Where a pin finds the entries of its table, `layout` bottom to top: the highest place where they lie next to
/// each other in that order and none is pinned. Its operands are brought there, to the top, unless they lie so
/// already.
fn pin_base(stack: &[u32], pins: &[u32], layout: &[u32]) -> Option<usize> {
    let len = layout.len();
    (0..=stack.len().checked_sub(len)?)
        .rev()
        .find(|&base| stack[base..base + len] == layout[..] && pins[base..base + len].iter().all(|&p| p == NONE))
}

/// The stacks while a schedule is written: the items, each marked if it must stay where it is (an operand
/// placed for an operation, an output in place), the copies of each value, and the moves so far.
struct Stacks<'a> {
    wide: &'a Wide,
    stack: Vec<u32>,
    fixed: Vec<bool>,
    alt: Vec<u32>,
    /// Per value: its copies on both stacks, and on the altstack.
    copies: Vec<u32>,
    on_alt: Vec<u32>,
    moves: Vec<Move>,
    /// The hints not read yet, which wait above the altstack, each marked while it waits; and those read, in
    /// the order read.
    pool: Vec<u32>,
    waiting: Vec<bool>,
    read: Vec<u32>,
    /// Per item: the table it is pinned in, or `NONE`. A pinned item is fixed, and not among the copies of its
    /// value until its table is released after its last read: nothing copies, moves or drops it.
    pins: Vec<u32>,
    /// Per table: the reads still to run.
    left: Vec<u32>,
    /// Per value: its pinned items, each of which serves an output once its table is released.
    held: Vec<u32>,
}

impl<'a> Stacks<'a> {
    fn new(wide: &'a Wide) -> Self {
        let (mut copies, mut on_alt) = (vec![0; wide.values()], vec![0; wide.values()]);
        for &v in wide.input.0.iter().chain(&wide.input.1) {
            copies[v as usize] += 1;
        }
        for &v in &wide.input.1 {
            on_alt[v as usize] += 1;
        }
        let (stack, mut alt) = wide.input.clone();
        alt.truncate(alt.len() - wide.hints.len());
        let mut waiting = vec![false; wide.values()];
        for &v in &wide.hints {
            waiting[v as usize] = true;
        }
        let (pool, read, moves) = (wide.hints.clone(), Vec::new(), Vec::new());
        let (fixed, pins, left) = (vec![false; stack.len()], vec![NONE; stack.len()], wide.reads());
        let held = vec![0; wide.values()];
        Stacks { wide, fixed, stack, alt, copies, on_alt, moves, pool, waiting, read, pins, left, held }
    }

    fn on_stack(&self, v: u32) -> u32 {
        self.copies[v as usize] - self.on_alt[v as usize]
    }

    /// The place of the copy of `v` nearest the top that `can` take, from the bottom; never a pinned one.
    fn nearest(&self, v: u32, can: impl Fn(usize) -> bool) -> Option<usize> {
        (0..self.stack.len()).rev().find(|&at| self.stack[at] == v && self.pins[at] == NONE && can(at))
    }

    fn depth(&self, at: usize) -> usize {
        self.stack.len() - 1 - at
    }

    /// Applies a move and records it: an operation, a copy or a move to the top, a drop, or a move between the
    /// stacks. A copy is not fixed.
    fn apply(&mut self, mv: Move) {
        let n = self.stack.len();
        match mv {
            Move::Line(i) => {
                let line = &self.wide.lines[i as usize];
                if let Kind::Pin(t) = line.kind {
                    // the entries stay where they are, fixed, out of the copies
                    let len = line.operands.len();
                    let base = pin_base(&self.stack, &self.pins, &line.operands).expect("the entries of a table");
                    for at in base..base + len {
                        self.copies[self.stack[at] as usize] -= 1;
                        self.held[self.stack[at] as usize] += 1;
                    }
                    self.fixed[base..base + len].fill(true);
                    self.pins[base..base + len].fill(t);
                    self.moves.push(mv);
                    self.read_table(t, 0);
                    return;
                }
                let base = n - line.operands.len();
                for &v in &self.stack[base..] {
                    self.copies[v as usize] -= 1;
                }
                self.stack.truncate(base);
                self.fixed.truncate(base);
                self.pins.truncate(base);
                // the hints raw code takes: those that wait are placed here, the others lie on top of the altstack
                for &h in &line.hints {
                    if std::mem::replace(&mut self.waiting[h as usize], false) {
                        self.read.push(h);
                    } else {
                        let top = self.alt.pop();
                        debug_assert_eq!(top, Some(h), "the hints raw code takes are on top of the altstack");
                    }
                    self.on_alt[h as usize] -= 1;
                    self.copies[h as usize] -= 1;
                }
                for &v in &line.results {
                    self.copies[v as usize] += 1;
                    self.stack.push(v);
                    self.fixed.push(false);
                    self.pins.push(NONE);
                }
                if let Some(t) = line.kind.reads() {
                    self.moves.push(mv);
                    self.read_table(t, 1);
                    return;
                }
            }
            Move::Op(OP_DROP | OP_NIP) => {
                let at = if mv == Move::Op(OP_NIP) { n - 2 } else { n - 1 };
                self.copies[self.stack[at] as usize] -= 1;
                self.stack.remove(at);
                self.fixed.remove(at);
                self.pins.remove(at);
            }
            Move::Op(OP_TOALTSTACK) => {
                let v = self.stack.pop().expect("an item");
                self.fixed.pop();
                self.pins.pop();
                self.on_alt[v as usize] += 1;
                self.alt.push(v);
            }
            Move::Op(OP_FROMALTSTACK) => {
                let v = self.alt.pop().expect("an item");
                self.on_alt[v as usize] -= 1;
                self.stack.push(v);
                self.fixed.push(false);
                self.pins.push(NONE);
            }
            _ => {
                shuffle_items(&mut self.stack, &mut Vec::new(), mv);
                shuffle_items(&mut self.fixed, &mut Vec::new(), mv);
                shuffle_items(&mut self.pins, &mut Vec::new(), mv);
                if matches!(mv, Move::Pick(_) | Move::Op(OP_DUP | OP_OVER)) {
                    self.copies[self.stack[n] as usize] += 1;
                    self.fixed[n] = false;
                    self.pins[n] = NONE;
                }
            }
        }
        self.moves.push(mv);
    }

    /// Counts `reads` reads of table `t`; after the last, its items are ordinary ones again.
    fn read_table(&mut self, t: u32, reads: u32) {
        self.left[t as usize] -= reads;
        if self.left[t as usize] > 0 {
            return;
        }
        for at in 0..self.stack.len() {
            if self.pins[at] == t {
                self.pins[at] = NONE;
                self.fixed[at] = false;
                self.copies[self.stack[at] as usize] += 1;
                self.held[self.stack[at] as usize] -= 1;
            }
        }
    }

    /// Takes a hint that waits off the altstack: one `OP_FROMALTSTACK`, as the hints will be placed in the order
    /// they are taken.
    fn take_hint(&mut self, v: u32) {
        self.waiting[v as usize] = false;
        self.on_alt[v as usize] -= 1;
        self.stack.push(v);
        self.fixed.push(false);
        self.pins.push(NONE);
        self.moves.push(Move::Op(OP_FROMALTSTACK));
        self.read.push(v);
    }

    /// Puts the hints that raw code `i` takes on top of the altstack, the first on top, where they are not: a
    /// placed program read in another order took some off. They come off, with what lies above them, and go back
    /// in order, and the operands, on top of the stack, are put back on top. Hints that still wait are placed
    /// where the code takes them.
    fn restore_hints(&mut self, i: u32) {
        let line = &self.wide.lines[i as usize];
        let (hints, placed) = (&line.hints, line.operands.len());
        let (m, n) = (self.alt.len(), hints.len());
        if hints.iter().all(|&h| self.waiting[h as usize]) || (m >= n && self.alt[m - n..].iter().rev().eq(hints)) {
            return;
        }
        let mut base = self.stack.len() - placed;
        while hints.iter().any(|&h| self.on_alt[h as usize] > 0) {
            self.pop_alt();
        }
        for &h in hints.iter().rev() {
            // one that came off before may lie below the operands
            let at = self.nearest(h, |_| true).expect("a hint off the altstack");
            base -= usize::from(at < base);
            self.apply_some(roll(self.depth(at)));
            self.apply(Move::Op(OP_TOALTSTACK));
        }
        let above = self.stack.len() - base - placed;
        if above > 0 {
            for _ in 0..placed {
                self.apply_some(roll(above + placed - 1));
            }
        }
    }

    /// Takes the top of the altstack off: the hints that still wait first, as they lie above it.
    fn pop_alt(&mut self) {
        for k in 0..self.pool.len() {
            let v = self.pool[k];
            if self.waiting[v as usize] {
                self.take_hint(v);
            }
        }
        self.apply(Move::Op(OP_FROMALTSTACK));
    }

    fn apply_some(&mut self, mv: Option<Move>) {
        if let Some(mv) = mv {
            self.apply(mv);
        }
    }

    /// `Program::fetch`: brings `v` to the top, leaving the top `placed` items in place below it, a copy if
    /// `wanted` copies are more than there are, else a move; a repeatable value is pushed.
    fn fetch_plain(&mut self, v: u32, placed: usize, wanted: u32, push: u32) {
        let n = self.stack.len();
        let short = self.copies[v as usize] < wanted;
        if let Some(at) = (0..n - placed).rev().find(|&at| self.stack[at] == v && self.pins[at] == NONE) {
            if short {
                self.apply(pick(n - 1 - at));
            } else {
                self.apply_some(roll(n - 1 - at));
            }
        } else if let Some(at) = self.nearest(v, |_| true) {
            self.apply(pick(n - 1 - at));
        } else {
            assert!(push != NONE, "the plain schedule takes a value from the altstack before it fetches it");
            self.apply(Move::Line(push));
        }
    }
}

/// The operations cut into trees: an operation whose one result is read once, by one operation, and is no output,
/// runs right before that operation, inside its tree; every other operation is the root of a tree.
struct Trees {
    /// Per value: the operation that gives it, if one does and it is not an input.
    producer: Vec<u32>,
    /// Per operation: whether it runs inside the tree of the operation that reads its result.
    inlined: Vec<bool>,
    /// Per root: the values its operations read that the inputs hold or other trees give, each once, in the order
    /// they are read. Repeatable values are not among them.
    external: Vec<Vec<u32>>,
    /// Per root: how many copies of each of those its operations read.
    reads: Vec<Vec<u32>>,
    /// Per root: whether it reads only what other such trees give, constants for one. It runs where it is first
    /// wanted, not when the greedy chooses it.
    lazy: Vec<bool>,
    /// Per value: the roots that read it as an external value, in the order written.
    readers: Vec<Vec<u32>>,
    /// Per root: the table of each read among its operations.
    tables: Vec<Vec<(u32, u32)>>,
}

impl Trees {
    fn new(wide: &Wide) -> Trees {
        let (values, count) = (wide.values(), wide.lines.len());
        let once = || wide.lines.iter().enumerate().filter(|(_, l)| !l.repeatable);
        let (mut producer, mut producers) = (vec![NONE; values], vec![0u32; values]);
        let (mut reads, mut reader) = (vec![0u32; values], vec![NONE; values]);
        for (i, line) in once() {
            for &v in &line.operands {
                reads[v as usize] += 1;
                reader[v as usize] = i as u32;
            }
            for &r in line.results.iter().filter(|r| !line.operands.contains(r)) {
                producers[r as usize] += 1;
                if producer[r as usize] == NONE {
                    producer[r as usize] = i as u32;
                }
            }
        }
        for &v in wide.input.0.iter().chain(&wide.input.1) {
            producer[v as usize] = NONE;
        }
        let outputs = wide.outputs();
        let mut inlined = vec![false; count];
        for (i, line) in once() {
            let &[r] = &line.results[..] else { continue };
            let r = r as usize;
            inlined[i] =
                producer[r] == i as u32 && producers[r] == 1 && reads[r] == 1 && outputs[r] == 0 && !wide.repeatable[r];
        }
        cut_chains(wide, &producer, &mut inlined);
        // the external values of each root, by a walk of its tree in the order the operands are placed
        let (mut external, mut reads_in) = (vec![Vec::new(); count], vec![Vec::new(); count]);
        let mut tables = vec![Vec::new(); count];
        let mut seen = vec![(NONE, 0); values];
        for (root, _) in once().filter(|(i, _)| !inlined[*i]) {
            let mut walk: Vec<(u32, usize)> = vec![(root as u32, 0)];
            while let Some(top) = walk.last_mut() {
                if let (Some(t), 0) = (wide.lines[top.0 as usize].kind.reads(), top.1) {
                    tables[root].push((t, top.0));
                }
                let operands = &wide.lines[top.0 as usize].operands;
                let Some(&v) = operands.get(top.1) else {
                    walk.pop();
                    continue;
                };
                top.1 += 1;
                let p = producer[v as usize];
                if wide.repeatable[v as usize] {
                    continue;
                } else if p != NONE && inlined[p as usize] {
                    walk.push((p, 0));
                } else if seen[v as usize].0 != root as u32 {
                    seen[v as usize] = (root as u32, external[root].len());
                    external[root].push(v);
                    reads_in[root].push(1);
                } else {
                    reads_in[root][seen[v as usize].1] += 1;
                }
            }
        }
        let mut lazy = vec![false; count];
        let mut readers = vec![Vec::new(); values];
        for (root, line) in once().filter(|(i, _)| !inlined[*i]) {
            let given = |v: &u32| producer[*v as usize] != NONE && lazy[producer[*v as usize] as usize];
            // a pin, and a tree that reads a table, run when chosen: the one where it is wanted, the other after
            // the pin
            let tabled = matches!(line.kind, Kind::Pin(_)) || !tables[root].is_empty();
            lazy[root] = !tabled && external[root].iter().all(given);
            for &v in &external[root] {
                readers[v as usize].push(root as u32);
            }
        }
        Trees { producer, inlined, external, reads: reads_in, lazy, readers, tables }
    }
}

/// Makes a root of each operation that would run inside the tree of the operation that reads its result as its
/// first operand, where the other operands of that one come later in the order written than the first operation
/// of its tree. A chain of such operations (a Merkle path, where each node is the first operand of the next
/// level) would otherwise be one tree that waits for everything the chain reads, while what that is piles up on
/// the stack. A first operand gains nothing from running inside the tree anyway: run just before, its result is
/// where it goes.
///
/// When things exist is taken from the order written: an input or a constant at the start, the result of a root
/// at its line, and what a tree reads when the last of it exists.
fn cut_chains(wide: &Wide, producer: &[u32], inlined: &mut [bool]) {
    const START: i64 = -1;
    // per operation: the first line of its tree, the line by which what it reads exists, and whether it reads
    // only constants
    let count = wide.lines.len();
    let (mut first, mut ready, mut constant) = (vec![0usize; count], vec![START; count], vec![false; count]);
    // the operation that gives `v` where it is read, if there is one
    let within = |v: u32, inlined: &[bool]| {
        let p = producer[v as usize];
        (!wide.repeatable[v as usize] && p != NONE && inlined[p as usize]).then_some(p as usize)
    };
    // when `v` exists
    let exists = |v: u32, inlined: &[bool], ready: &[i64], constant: &[bool]| {
        let p = producer[v as usize];
        match (wide.repeatable[v as usize], within(v, inlined)) {
            (true, _) => START,
            (_, Some(p)) => ready[p],
            _ if p == NONE || constant[p as usize] => START,
            _ => p as i64,
        }
    };
    for (i, line) in wide.lines.iter().enumerate().filter(|(_, l)| !l.repeatable) {
        if let Some(p) = line.operands.first().and_then(|&v| within(v, inlined)) {
            let others = line.operands[1..].iter().map(|&o| exists(o, inlined, &ready, &constant));
            if others.max().unwrap_or(START) > first[p] as i64 {
                inlined[p] = false;
            }
        }
        let inside = line.operands.iter().filter_map(|&v| within(v, inlined));
        first[i] = inside.map(|p| first[p]).min().unwrap_or(i).min(i);
        ready[i] = line.operands.iter().map(|&v| exists(v, inlined, &ready, &constant)).max().unwrap_or(START);
        let given = |v: &u32| {
            let p = producer[*v as usize];
            wide.repeatable[*v as usize] || (p != NONE && constant[p as usize])
        };
        constant[i] = line.operands.iter().all(given);
    }
}

/// The orders [`schedule_greedy`] tries.
const ORDERS: [Order; 3] = [Order::Written, Order::Consuming, Order::Scored];

/// The order the trees run in.
#[derive(Clone, Copy, Debug)]
enum Order {
    /// The order written: of the trees whose operands exist, the first.
    Written,
    /// Of those, the one whose operands are cheapest to bring to the top.
    Scored,
    /// Of those that take the last copy of one of the top items, the one whose operands are cheapest to bring to
    /// the top; if none does, the first in the order written.
    Consuming,
}

/// A schedule being written by [`Order`].
struct Greedy<'a> {
    st: Stacks<'a>,
    trees: &'a Trees,
    cost: Cost,
    pushes: Vec<u32>,
    /// Per operation: whether it ran.
    done: Vec<bool>,
    /// Per value: the copies the outputs want; the copies the operations still to run consume and read; and how
    /// many of those operations leave it after reading it (`OP_SIZE`).
    outputs: Vec<u32>,
    consumes: Vec<u32>,
    reads: Vec<u32>,
    keeps: Vec<u32>,
    /// Per root: the external values that trees still to run give, and the tables it reads that are not pinned
    /// yet.
    missing: Vec<u32>,
    /// Per table: the roots that wait for its pin.
    waiting: Vec<Vec<u32>>,
    /// The roots whose external values exist, and per root whether it is one of them.
    ready: BTreeSet<u32>,
    is_ready: Vec<bool>,
    /// Per value: how many of its readers have run, at least.
    cursor: Vec<usize>,
    /// Per value: its depth among the top `NEAR` items, valid where `stamp` is the current one.
    near: Vec<(u32, u32)>,
    stamp: u32,
}

/// One operation whose operands are being placed: which arrangement, and how many are on top.
struct Frame {
    line: u32,
    arrangement: usize,
    placed: usize,
}

impl<'a> Greedy<'a> {
    fn new(wide: &'a Wide, trees: &'a Trees, cost: Cost) -> Self {
        let values = wide.values();
        let (mut consumes, mut reads, mut keeps) = (vec![0; values], vec![0; values], vec![0; values]);
        for line in wide.lines.iter().filter(|l| !l.repeatable) {
            for (v, read, consumed) in taken(line) {
                reads[v as usize] += read;
                consumes[v as usize] += consumed;
                keeps[v as usize] += (read > consumed) as u32;
            }
        }
        let count = wide.lines.len();
        let mut missing = vec![0; count];
        let mut ready = BTreeSet::new();
        let mut is_ready = vec![false; count];
        let mut waiting = vec![Vec::new(); wide.tables.len()];
        for (root, external) in trees.external.iter().enumerate() {
            let line = &wide.lines[root];
            if line.repeatable || trees.inlined[root] || trees.lazy[root] {
                continue;
            }
            let made = |v: &&u32| {
                let p = trees.producer[**v as usize];
                p != NONE && !trees.lazy[p as usize]
            };
            missing[root] = external.iter().filter(made).count() as u32;
            let mut tables: Vec<u32> = trees.tables[root].iter().map(|r| r.0).collect();
            tables.sort_unstable();
            tables.dedup();
            for t in tables {
                missing[root] += 1;
                waiting[t as usize].push(root as u32);
            }
            if missing[root] == 0 {
                ready.insert(root as u32);
                is_ready[root] = true;
            }
        }
        Greedy {
            st: Stacks::new(wide),
            trees,
            cost,
            pushes: wide.pushes(),
            done: vec![false; count],
            outputs: wide.outputs(),
            consumes,
            reads,
            keeps,
            missing,
            waiting,
            ready,
            is_ready,
            cursor: vec![0; values],
            near: vec![(NONE, 0); values],
            stamp: 0,
        }
    }

    fn wide(&self) -> &'a Wide {
        self.st.wide
    }

    /// The moves: every tree, in `order`, then the outputs put in place.
    fn run(self, order: Order) -> Vec<Move> {
        self.run_reading(order).0
    }

    /// [`run`](Self::run), with the hints in the order the moves take them off the altstack.
    fn run_reading(mut self, order: Order) -> (Vec<Move>, Vec<u32>) {
        self.drop_dead();
        while let Some(root) = self.choose(order) {
            self.tree(root);
        }
        for root in 0..self.done.len() {
            if self.trees.lazy[root] && !self.done[root] && !self.trees.inlined[root] {
                self.pull(root as u32);
            }
        }
        debug_assert!(self.done.iter().zip(&self.wide().lines).all(|(&d, l)| d || l.repeatable));
        self.finish();
        // hints that nothing took, which only the outputs want
        for k in 0..self.st.pool.len() {
            let v = self.st.pool[k];
            if self.st.waiting[v as usize] {
                self.st.read.push(v);
            }
        }
        (tighten(std::mem::take(&mut self.st.moves)), std::mem::take(&mut self.st.read))
    }

    fn measure(&self, bytes: u64, varops: u64) -> (u64, u64) {
        match self.cost {
            Cost::Bytes => (bytes, varops),
            Cost::Varops => (varops, bytes),
        }
    }

    /// The copies of `v` the operations still to run and the outputs want: what they consume, and one more while
    /// an operation that leaves it reads it and no output keeps one, as that operation may run after the ones that
    /// consume it. None of a repeatable value, which is pushed where it is wanted.
    fn demand(&self, v: u32) -> u32 {
        let v = v as usize;
        match self.wide().repeatable[v] {
            true => 0,
            false => wanted(self.outputs[v].saturating_sub(self.st.held[v]), self.consumes[v], self.keeps[v]),
        }
    }

    /// Whether a copy of `v` on the stack can be dropped: there are more than are wanted, and it is not the last
    /// one on the stack of a value an operation still reads.
    fn surplus(&self, v: u32) -> bool {
        self.st.copies[v as usize] > self.demand(v) && (self.st.on_stack(v) > 1 || self.reads[v as usize] == 0)
    }

    /// The copies of `v` there must be when operation `line`, which reads it, runs: what it reads, or what it
    /// consumes and what the others and the outputs want after it, whichever is more.
    fn need(&self, line: u32, v: u32) -> u32 {
        let line = &self.wide().lines[line as usize];
        let reads = line.operands.iter().filter(|&&o| o == v).count() as u32;
        let consumes = line.consumes.iter().find(|c| c.0 == v).map_or(0, |c| c.1);
        let v = v as usize;
        // the outputs that copies on the stack serve: not those that pinned items will, nor, for a pin, those
        // that the items it pins will
        let pinned = self.st.held[v] + if matches!(line.kind, Kind::Pin(_)) { reads } else { 0 };
        let outputs = self.outputs[v].saturating_sub(pinned);
        let after = wanted(outputs, self.consumes[v] - consumes, self.keeps[v] - (reads > consumes) as u32);
        reads.max(consumes + after)
    }

    /// Whether `v` is computed inside the tree being run, right where it is read.
    fn inside(&self, v: u32) -> bool {
        let p = self.trees.producer[v as usize];
        !self.wide().repeatable[v as usize] && p != NONE && self.trees.inlined[p as usize] && !self.done[p as usize]
    }

    /// The next tree: none once all have run.
    ///
    /// By score, the candidates are the first `WRITTEN` trees that can run in the order written and the readers
    /// that can run of the top `TOP` items, at most `READERS` of each: a step looks at a bounded number of trees
    /// and prices at most `PRICED` operands of each within the top `NEAR` items, so the whole run is linear in
    /// the operations, besides the copies and moves themselves. A reader that ran is passed over once.
    fn choose(&mut self, order: Order) -> Option<u32> {
        let first = *self.ready.first()?;
        if let Order::Written = order {
            return Some(first);
        }
        let consuming = matches!(order, Order::Consuming);
        let mut candidates: Vec<u32> = match consuming {
            true => Vec::new(),
            false => self.ready.iter().take(WRITTEN).copied().collect(),
        };
        let n = self.st.stack.len();
        for depth in 0..TOP.min(n) {
            let v = self.st.stack[n - 1 - depth] as usize;
            let readers = &self.trees.readers[v];
            while self.cursor[v] < readers.len() && self.done[readers[self.cursor[v]] as usize] {
                self.cursor[v] += 1;
            }
            let next = readers[self.cursor[v]..].iter().take(READERS);
            let wanted = |r: &&u32| self.is_ready[**r as usize] && (!consuming || self.takes_last(**r, v as u32));
            candidates.extend(next.filter(wanted));
        }
        candidates.sort_unstable();
        candidates.dedup();
        self.stamp += 1;
        for depth in 0..NEAR.min(n) {
            let v = self.st.stack[n - 1 - depth] as usize;
            if self.near[v].0 != self.stamp {
                self.near[v] = (self.stamp, depth as u32);
            }
        }
        candidates.into_iter().min_by_key(|&root| (self.score(root), root)).or(Some(first))
    }

    /// Whether tree `root` reads the last copies of `v` that anything wants, as far as its first `NEAR` external
    /// values show.
    fn takes_last(&self, root: u32, v: u32) -> bool {
        let external = &self.trees.external[root as usize];
        let Some(k) = external.iter().take(NEAR).position(|&e| e == v) else { return false };
        self.outputs[v as usize] == 0 && self.trees.reads[root as usize][k] == self.reads[v as usize]
    }

    /// What fetching the first `PRICED` external values of a tree would cost now, roughly: a copy while other
    /// operations read the value, else a move, from where it lies among the top `NEAR` items (or from below
    /// them), or a move off the altstack.
    fn score(&self, root: u32) -> (u64, u64) {
        let (mut bytes, mut varops) = (0, 0);
        for &v in self.trees.external[root as usize].iter().take(PRICED) {
            let p = self.trees.producer[v as usize];
            if p != NONE && self.trees.lazy[p as usize] && !self.done[p as usize] {
                continue;
            }
            let mv = if self.st.on_stack(v) == 0 {
                Some(Move::Op(OP_FROMALTSTACK))
            } else {
                let (stamp, depth) = self.near[v as usize];
                let depth = if stamp == self.stamp { depth as usize } else { NEAR };
                match self.reads[v as usize] > 1 || self.outputs[v as usize] > 0 {
                    true => Some(pick(depth)),
                    false => roll(depth),
                }
            };
            if let Some(mv) = mv {
                bytes += move_bytes(mv) as u64;
                varops += shuffle_varops(mv, |_| write(self.wide().spans[v as usize]));
            }
        }
        // each read of a table: the `<k> OP_ADD` to reach it from the top as the stack stands
        let n = self.st.stack.len();
        for &(t, line) in &self.trees.tables[root as usize] {
            let k = (0..NEAR.min(n)).find(|&depth| self.st.pins[n - 1 - depth] == t).unwrap_or(NEAR);
            let (b, v) = self.wide().read_extra(line, k);
            (bytes, varops) = (bytes + b, varops + v);
        }
        self.measure(bytes, varops)
    }

    /// Runs a tree: what it reads from the altstack onto the stack, the lazy trees that give what it reads, then
    /// its operations.
    fn tree(&mut self, root: u32) {
        let trees = self.trees;
        let external = &trees.external[root as usize];
        for &v in external {
            if self.st.waiting[v as usize] && self.st.on_stack(v) == 0 {
                self.st.take_hint(v);
            }
        }
        while external.iter().any(|&v| self.st.on_alt[v as usize] > 0 && self.st.on_stack(v) == 0) {
            self.st.pop_alt();
        }
        for &v in external {
            let p = self.trees.producer[v as usize];
            if p != NONE && self.trees.lazy[p as usize] && !self.done[p as usize] {
                self.pull(p);
            }
        }
        self.operations(root);
        self.drop_dead();
        // the trees that read its results
        let results = &self.wide().lines[root as usize].results;
        for (k, &r) in results.iter().enumerate() {
            if results[..k].contains(&r) || self.trees.producer[r as usize] != root {
                continue;
            }
            for &reader in &self.trees.readers[r as usize] {
                self.arrive(reader);
            }
        }
        if let Kind::Pin(t) = self.wide().lines[root as usize].kind {
            for k in 0..self.waiting[t as usize].len() {
                self.arrive(self.waiting[t as usize][k]);
            }
        }
        self.ready.remove(&root);
        self.is_ready[root as usize] = false;
    }

    /// One more of what `root` waits for exists.
    fn arrive(&mut self, root: u32) {
        let root = root as usize;
        self.missing[root] -= 1;
        if self.missing[root] == 0 {
            self.ready.insert(root as u32);
            self.is_ready[root] = true;
        }
    }

    /// Runs a lazy tree and the lazy trees it reads from, each after those it reads from.
    fn pull(&mut self, root: u32) {
        let mut wanted = vec![root];
        while let Some(&tree) = wanted.last() {
            if self.done[tree as usize] {
                wanted.pop();
                continue;
            }
            let producer = |v: &u32| self.trees.producer[*v as usize];
            let next = self.trees.external[tree as usize].iter().map(producer).find(|&p| !self.done[p as usize]);
            match next {
                Some(p) => wanted.push(p),
                None => {
                    wanted.pop();
                    self.operations(tree);
                    self.drop_dead();
                }
            }
        }
    }

    /// Runs the operations of a tree depth first: the operands of each are placed in the cheapest of its
    /// arrangements, and one computed inside the tree is computed where it goes. What is placed is fixed, so
    /// that the operations computed above it take only other copies.
    fn operations(&mut self, root: u32) {
        let mut frames = vec![Frame { line: root, arrangement: self.arrange(root), placed: self.in_place(root) }];
        while let Some(frame) = frames.last_mut() {
            let line = &self.wide().lines[frame.line as usize];
            if frame.placed < line.operands.len() {
                let v = line.arrangements[frame.arrangement][frame.placed];
                frame.placed += 1;
                if self.inside(v) {
                    let p = self.trees.producer[v as usize];
                    frames.push(Frame { line: p, arrangement: self.arrange(p), placed: 0 });
                } else {
                    let line = frame.line;
                    self.fetch(line, v);
                }
                continue;
            }
            let line = frame.line;
            frames.pop();
            self.run_line(line);
            if !frames.is_empty() {
                *self.st.fixed.last_mut().expect("the result") = true;
            }
        }
    }

    /// For a pin whose entries lie next to each other in order, none of them fixed, and each with as many copies
    /// as the pin needs to take it: all its operands, as placed, so that it pins them where they are with no
    /// moves. Else 0.
    fn in_place(&mut self, root: u32) -> usize {
        let line = &self.wide().lines[root as usize];
        let (st, len) = (&self.st, line.operands.len());
        if !matches!(line.kind, Kind::Pin(_)) {
            return 0;
        }
        let Some(base) = pin_base(&st.stack, &st.pins, &line.operands) else { return 0 };
        let free = (base..base + len).all(|at| !st.fixed[at]);
        if !free || taken(line).any(|(v, _, _)| st.on_stack(v) < self.need(root, v)) {
            return 0;
        }
        len
    }

    fn run_line(&mut self, i: u32) {
        self.st.restore_hints(i);
        self.st.apply(Move::Line(i));
        self.done[i as usize] = true;
        for (v, read, consumed) in taken(&self.wide().lines[i as usize]) {
            self.reads[v as usize] -= read;
            self.consumes[v as usize] -= consumed;
            self.keeps[v as usize] -= (read > consumed) as u32;
        }
    }

    /// Brings `v` to the top as an operand of operation `line`, and fixes it there: a push if it is repeatable,
    /// else a copy if fewer copies are on the stack than `line` needs, else a move of the copy nearest the top
    /// that is not fixed. Copies on the altstack do not count: the tree may still read the value, and nothing
    /// comes off the altstack inside a tree.
    fn fetch(&mut self, line: u32, v: u32) {
        let st = &self.st;
        let mv = if self.wide().repeatable[v as usize] {
            Some(Move::Line(self.pushes[v as usize]))
        } else {
            let free = match st.on_stack(v) >= self.need(line, v) {
                true => st.nearest(v, |at| !st.fixed[at]),
                false => None,
            };
            match free {
                Some(at) => roll(st.depth(at)),
                None => Some(pick(st.depth(st.nearest(v, |_| true).expect("a copy on the stack")))),
            }
        };
        self.st.apply_some(mv);
        *self.st.fixed.last_mut().expect("the operand") = true;
    }

    /// The arrangement of operation `line` whose operands cost least to place now. Of those that cost as much by
    /// the objective, the one with the fewest fetched operands below an operand computed in place (each of them
    /// makes the fetches of that computation one item deeper), then the cheaper by the other cost, then the
    /// written one.
    fn arrange(&self, line: u32) -> usize {
        let arrangements = &self.wide().lines[line as usize].arrangements;
        if arrangements.len() == 1 {
            return 0;
        }
        let below = |arrangement: &[u32]| {
            let (mut fetched, mut below) = (0, 0);
            for &v in arrangement {
                match self.inside(v) {
                    true => below += fetched,
                    false => fetched += 1,
                }
            }
            below
        };
        let key = |k: usize| {
            let (cost, other) = self.placing(line, &arrangements[k]);
            (cost, below(&arrangements[k]), other, k)
        };
        (0..arrangements.len()).min_by_key(|&k| key(k)).expect("an arrangement")
    }

    /// What placing the operands of `line` in `arrangement` costs, by the moves [`Greedy::fetch`] would make on
    /// the stack as it is. An operand computed inside the tree, or pushed, costs the same in every arrangement and
    /// is counted as nothing.
    fn placing(&self, line: u32, arrangement: &[u32]) -> (u64, u64) {
        let st = &self.st;
        let n = st.stack.len();
        // the items taken from below, and those placed on top
        let (mut taken, mut placed): (Vec<usize>, Vec<u32>) = (Vec::new(), Vec::new());
        let mut copied: Vec<u32> = Vec::new();
        let (mut bytes, mut varops) = (0, 0);
        // the depth of the item at `at` once those are taken and placed
        let depth = |at: usize, taken: &[usize], placed: &[u32]| {
            n - 1 - at - taken.iter().filter(|&&t| t > at).count() + placed.len()
        };
        for &v in arrangement {
            if self.wide().repeatable[v as usize] || self.inside(v) {
                placed.push(v);
                continue;
            }
            let have = st.on_stack(v) + copied.iter().filter(|&&c| c == v).count() as u32;
            let free = match have >= self.need(line, v) {
                true => st.nearest(v, |at| !st.fixed[at] && !taken.contains(&at)),
                false => None,
            };
            let mv = match free {
                Some(at) => {
                    let mv = roll(depth(at, &taken, &placed));
                    taken.push(at);
                    mv
                }
                None => {
                    copied.push(v);
                    match placed.iter().rposition(|&p| p == v) {
                        Some(k) => Some(pick(placed.len() - 1 - k)),
                        None => st.nearest(v, |at| !taken.contains(&at)).map(|at| pick(depth(at, &taken, &placed))),
                    }
                }
            };
            if let Some(mv) = mv {
                bytes += move_bytes(mv) as u64;
                varops += shuffle_varops(mv, |_| write(self.wide().spans[v as usize]));
            }
            placed.push(v);
        }
        self.measure(bytes, varops)
    }

    /// Drops what nothing wants any more from the top two items; with tables, first a long run of it below a few
    /// items that are wanted.
    fn drop_dead(&mut self) {
        if !self.wide().tables.is_empty() {
            self.drop_below();
        }
        loop {
            let n = self.st.stack.len();
            let dead =
                |depth: usize| n > depth && !self.st.fixed[n - 1 - depth] && self.surplus(self.st.stack[n - 1 - depth]);
            match (dead(0), dead(1)) {
                (true, _) => self.st.apply(Move::Op(OP_DROP)),
                (false, true) => self.st.apply(Move::Op(OP_NIP)),
                _ => break,
            }
        }
    }

    /// Brings the stacks to the outputs: what lies on the altstack above the part that is in place comes off,
    /// what nothing wants is dropped, the rest of the altstack is fetched, and the outputs of the stack that are
    /// not in order above the longest part of them that is.
    fn finish(&mut self) {
        let wide = self.wide();
        let (out_stack, out_alt) = (&wide.output.0, &wide.output.1);
        let count = |items: &[u32]| {
            let mut counts: HashMap<u32, u32> = HashMap::new();
            for &v in items {
                *counts.entry(v).or_default() += 1;
            }
            counts
        };
        // the part of the altstack in place, short of a value wanted elsewhere that has no copy outside it
        let mut keep = self.st.alt.iter().zip(out_alt).take_while(|(a, b)| a == b).count();
        loop {
            let (kept, elsewhere) = (count(&self.st.alt[..keep]), count(&[&out_alt[keep..], &out_stack[..]].concat()));
            let alone = |&v: &u32| {
                !wide.repeatable[v as usize] && elsewhere.contains_key(&v) && self.st.copies[v as usize] == kept[&v]
            };
            match self.st.alt[..keep].iter().position(alone) {
                Some(at) => keep = at,
                None => break,
            }
        }
        while self.st.alt.len() > keep {
            self.st.pop_alt();
        }
        let mut at = self.st.stack.len();
        while at > 0 {
            at -= 1;
            let v = self.st.stack[at] as usize;
            if self.st.copies[v] > self.outputs[v] {
                match self.st.depth(at) {
                    1 => self.st.apply(Move::Op(OP_NIP)),
                    depth => {
                        self.st.apply_some(roll(depth));
                        self.st.apply(Move::Op(OP_DROP));
                    }
                }
            }
        }
        let mut left = count(&[&out_alt[keep..], &out_stack[..]].concat());
        for &v in &out_alt[keep..] {
            self.place(v, left[&v]);
            *left.get_mut(&v).expect("counted") -= 1;
            self.st.apply(Move::Op(OP_TOALTSTACK));
        }
        // the longest part of the outputs that is in order stays
        let mut in_order = 0;
        for at in 0..self.st.stack.len() {
            if out_stack.get(in_order) == Some(&self.st.stack[at]) {
                self.st.fixed[at] = true;
                in_order += 1;
            }
        }
        let mut left = count(&out_stack[in_order..]);
        for &v in &out_stack[in_order..] {
            self.place(v, left[&v]);
            *left.get_mut(&v).expect("counted") -= 1;
            *self.st.fixed.last_mut().expect("the output") = true;
        }
    }

    /// Drops a long run of items that nothing wants (a table after its last read) below a few that are wanted:
    /// those few onto the altstack and back, and the run two at a time, instead of one `OP_NIP` or `OP_ROLL` each.
    fn drop_below(&mut self) {
        const KEPT: usize = 4;
        let st = &self.st;
        let n = st.stack.len();
        let kept =
            (0..n.min(KEPT + 1)).take_while(|&d| !st.fixed[n - 1 - d] && !self.surplus(st.stack[n - 1 - d])).count();
        if kept > KEPT {
            return;
        }
        // what `surplus` says of each as those above it are dropped
        let mut dropped: HashMap<u32, u32> = HashMap::new();
        let mut dead = |at: usize| {
            let v = st.stack[at];
            let gone = dropped.get(&v).copied().unwrap_or(0);
            let (copies, on_stack) = (st.copies[v as usize] - gone, st.on_stack(v) - gone);
            let surplus = !st.fixed[at] && copies > self.demand(v) && (on_stack > 1 || self.reads[v as usize] == 0);
            if surplus {
                *dropped.entry(v).or_default() += 1;
            }
            surplus
        };
        let run = (0..n - kept).rev().take_while(|&at| dead(at)).count();
        if run < 4 * kept + 2 {
            return;
        }
        for _ in 0..kept {
            self.st.apply(Move::Op(OP_TOALTSTACK));
        }
        for _ in 0..run {
            self.st.apply(Move::Op(OP_DROP));
        }
        for _ in 0..kept {
            self.st.apply(Move::Op(OP_FROMALTSTACK));
        }
    }

    /// Brings `v` to the top with `wanted` copies of it still to be placed: a move of the copy nearest the top
    /// that is not fixed if there are enough of those, else a copy, or a push.
    fn place(&mut self, v: u32, wanted: u32) {
        let st = &self.st;
        let free = (0..st.stack.len()).filter(|&at| st.stack[at] == v && !st.fixed[at]).count() as u32;
        let mv = match (free >= wanted, st.nearest(v, |at| !st.fixed[at]), st.nearest(v, |_| true)) {
            (true, Some(at), _) => roll(st.depth(at)),
            (_, _, Some(at)) => Some(pick(st.depth(at))),
            _ => Some(Move::Line(self.pushes[v as usize])),
        };
        self.st.apply_some(mv);
    }
}

/// Each value an operation reads, once: how many copies it reads and how many it consumes.
fn taken(line: &Line<u32>) -> impl Iterator<Item = (u32, u32, u32)> + '_ {
    let first = |&(k, v): &(usize, &u32)| !line.operands[..k].contains(v);
    let operands = line.operands.iter().enumerate().filter(first).map(|(_, &v)| {
        let reads = line.operands.iter().filter(|&&o| o == v).count() as u32;
        (v, reads, line.consumes.iter().find(|c| c.0 == v).map_or(0, |c| c.1))
    });
    // the hints raw code takes, each once: a copy that came off the altstack is kept for it
    operands.chain(line.hints.iter().map(|&h| (h, 1, 1)))
}

/// The copies of a value wanted by `outputs`, by operations that consume `consumes` copies of it, and by `keeps`
/// operations that read it and leave it: those need one more copy where no output keeps one.
fn wanted(outputs: u32, consumes: u32, keeps: u32) -> u32 {
    outputs + consumes + (outputs == 0 && keeps > 0) as u32
}

/// `moves` with runs that one opcode does replaced by it, and moves that undo each other left out: `OVER OVER` is
/// `2DUP`, `2 PICK 2 PICK 2 PICK` is `3DUP`, `3 PICK 3 PICK` is `2OVER`, `SWAP OVER` is `TUCK`, `3 ROLL 3 ROLL` is
/// `2SWAP`, `5 ROLL 5 ROLL` is `2ROT`, `SWAP DROP` is `NIP`, `DROP DROP` is `2DROP`. Each is shorter and costs
/// fewer varops than what it replaces, on any stack.
pub(crate) fn tighten(moves: Vec<Move>) -> Vec<Move> {
    use Move::{Op, Pick, Roll};
    let mut out: Vec<Move> = Vec::with_capacity(moves.len());
    for mv in moves {
        out.push(mv);
        loop {
            let n = out.len();
            let last = |k: usize| &out[n - k.min(n)..];
            let (k, by) = match (last(3), last(2)) {
                ([Pick(2), Pick(2), Pick(2)], _) => (3, Some(Op(OP_3DUP))),
                ([Op(OP_ROT), Op(OP_ROT), Op(OP_ROT)], _) => (3, None),
                (_, [Op(OP_OVER), Op(OP_OVER)]) => (2, Some(Op(OP_2DUP))),
                (_, [Pick(3), Pick(3)]) => (2, Some(Op(OP_2OVER))),
                (_, [Op(OP_SWAP), Op(OP_OVER)]) => (2, Some(Op(OP_TUCK))),
                (_, [Roll(3), Roll(3)]) => (2, Some(Op(OP_2SWAP))),
                (_, [Roll(5), Roll(5)]) => (2, Some(Op(OP_2ROT))),
                (_, [Op(OP_SWAP), Op(OP_DROP)]) => (2, Some(Op(OP_NIP))),
                (_, [Op(OP_DROP), Op(OP_DROP)]) => (2, Some(Op(OP_2DROP))),
                (_, [Op(OP_SWAP), Op(OP_SWAP)]) => (2, None),
                (_, [Op(OP_DUP | OP_OVER) | Pick(_), Op(OP_DROP)]) => (2, None),
                _ => break,
            };
            out.truncate(n - k);
            out.extend(by);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A random program: inputs on both stacks, a few operations on values chosen at random, and outputs that
    /// leave some values out and name others twice.
    pub(crate) fn random_program(seed: u64) -> String {
        let mut random = crate::evalscript::Random::new(seed);
        let name = |i: usize| format!("v{i}");
        let (on_stack, on_alt) = (random.below(5), random.below(4));
        let given: Vec<String> =
            (0..on_stack + on_alt).map(|i| name(if random.below(6) == 0 { random.below(i + 1) } else { i })).collect();
        let mut text = format!("in {} | {}\n", given[..on_stack].join(" "), given[on_stack..].join(" "));
        let mut values: Vec<String> = (0..on_stack + on_alt).map(name).filter(|n| given.contains(n)).collect();
        let (mut lines, mut unused) = (String::new(), Vec::new());
        for _ in 0..1 + random.below(12) {
            let templates: [(usize, usize, &str); 9] = [
                (0, 1, "7"),
                (0, 1, "0x00112233"),
                (1, 1, "SHA256"),
                (1, 0, "VERIFY"),
                (1, 2, "SIZE"),
                (2, 1, "CAT"),
                (2, 1, "SUB"),
                (2, 0, "EQUALVERIFY"),
                (3, 1, "CAT ADD"),
            ];
            let (takes, gives, code) = templates[random.below(templates.len())];
            if takes > 0 && values.is_empty() {
                continue;
            }
            let operands: Vec<String> = (0..takes).map(|_| values[random.below(values.len())].clone()).collect();
            let results: Vec<String> = (0..gives).map(|k| name(100 + values.len() + k)).collect();
            lines += &format!("{} = {} : {code}\n", results.join(" "), operands.join(" "));
            unused.retain(|v| !operands.contains(v));
            unused.extend(results.iter().cloned());
            values.extend(results);
        }
        let mut side = |most: usize| {
            let count = random.below(most);
            let names: Vec<String> =
                (0..count).filter_map(|_| values.get(random.below(values.len().max(1))).cloned()).collect();
            unused.retain(|v| !names.contains(v));
            names.join(" ")
        };
        text += &format!("out {} | {}\n{lines}", side(4), side(3));
        text + &format!("drop {}\n", unused.join(" "))
    }

    /// `n` rounds that each read the values of the rounds 1, 3 and 7 before and a key.
    pub(crate) fn mix(n: usize) -> String {
        let inputs: Vec<String> = (0..7).map(|i| format!("x{i}:32")).collect();
        let mut text = format!("in {} k:8\nout x{}\n", inputs.join(" "), n + 6);
        for i in 7..7 + n {
            text += &format!("a{i} = x{} x{} : XOR\nb{i} = a{i} k : CAT SHA256\n", i - 1, i - 3);
            text += &format!("x{i} = b{i} x{} : XOR\n", i - 7);
        }
        text
    }

    /// A Merkle path of `n` levels: the position is read at each level.
    pub(crate) fn merkle(n: usize) -> String {
        let siblings: Vec<String> = (0..n).rev().map(|i| format!("s{i}:32")).collect();
        let mut text = format!("in {} node0:32 pos0:8\nout node{n}\n", siblings.join(" "));
        for i in 0..n {
            text += &format!("b{i} = pos{i} : 2 MOD\np{i} = node{i} s{i} b{i} : ROLL CAT\n");
            text += &format!("node{} = p{i} : SHA256\npos{} = pos{i} : 1 RSHIFT\n", i + 1, i + 1);
        }
        text + &format!("drop pos{n}\n")
    }

    fn measure(wide: &Wide, moves: &[Move], cost: Cost) -> (u64, u64) {
        let (bytes, varops) = (wide.code(moves).len() as u64, wide.varops(moves, 0));
        match cost {
            Cost::Bytes => (bytes, varops),
            Cost::Varops => (varops, bytes),
        }
    }

    /// The plain schedule of the wide form makes the moves of the search's own, in linear time.
    #[test]
    fn the_wide_plain_schedule_is_the_plain_one() {
        let mut compared = 0;
        for seed in 0..2000 {
            let text = random_program(seed);
            let Ok(program) = Program::parse(&text) else { continue };
            let (wide, compact) = (program.wide().unwrap(), program.compact.as_deref().unwrap());
            let plain = compact.plain();
            assert_eq!(wide.plain(), plain, "{text}");
            assert_eq!(wide.varops(&plain, 0), compact.varops(&plain, 0), "{text}");
            compared += 1;
        }
        assert!(compared > 1500, "{compared}");
    }

    /// With a limit on the items, the greedy scheduler takes the cheapest of its schedules that keep to it, and the
    /// one with the fewest items where none does.
    #[test]
    fn keeps_to_a_limit_where_a_schedule_does() {
        let (mut chosen, mut fewest) = (0, 0);
        let mut texts: Vec<String> = (0..200).map(random_program).collect();
        texts.extend([mix(80), merkle(60)]);
        for text in &texts {
            let Ok(program) = Program::parse(text) else { continue };
            let wide = program.wide().unwrap();
            let trees = Trees::new(wide);
            let mut all: Vec<Vec<Move>> = [Cost::Bytes, Cost::Varops]
                .into_iter()
                .flat_map(|cost| ORDERS.map(|order| Greedy::new(wide, &trees, cost).run(order)))
                .collect();
            all.push(wide.plain());
            let peaks: Vec<usize> = all.iter().map(|m| wide.peak(m)).collect();
            let (low, high) = (*peaks.iter().min().unwrap(), *peaks.iter().max().unwrap());
            let free = wide.peak(&greedy(wide, Cost::Bytes, 0));
            for max in [low.saturating_sub(1), low, free.saturating_sub(1), high] {
                let moves = greedy_within(wide, Cost::Bytes, 0, Some(max));
                program.verify(&wide.code(&moves)).unwrap();
                let peak = wide.peak(&moves);
                if max >= low {
                    assert!(peak <= max, "{max} {peak} {peaks:?}\n{text}");
                    chosen += usize::from(free > max);
                } else {
                    assert_eq!(peak, low, "{text}");
                    fewest += 1;
                }
            }
        }
        assert!(chosen > 10 && fewest > 10, "{chosen} {fewest}");
    }

    /// The greedy schedule passes the check and is never worse than the plain one, by the cost it is made for.
    #[test]
    fn greedy_schedules_are_checked_and_no_worse_than_plain() {
        let texts = (0..1500).map(random_program).chain([mix(5), mix(60), merkle(4), merkle(40)]);
        for text in texts {
            let Ok(program) = Program::parse(&text) else { continue };
            let wide = program.wide().unwrap();
            for cost in [Cost::Bytes, Cost::Varops] {
                let found = schedule_greedy(&program, cost).unwrap_or_else(|e| panic!("{e}\n{text}"));
                program.verify(&found.script).unwrap();
                let plain = wide.plain();
                let found_cost = match cost {
                    Cost::Bytes => (found.script.len() as u64, found.varops),
                    Cost::Varops => (found.varops, found.script.len() as u64),
                };
                assert!(found_cost <= measure(wide, &plain, cost), "{cost:?}\n{text}");
                assert_eq!(found.plain_bytes, wide.code(&plain).len());
            }
        }
    }

    /// Each rewrite of [`tighten`] leaves the stacks as the moves it replaces do, in fewer bytes and varops.
    #[test]
    fn tightened_moves_do_the_same_for_less() {
        use Move::{Op, Pick, Roll};
        let runs: [&[Move]; 12] = [
            &[Op(OP_OVER), Op(OP_OVER)],
            &[Pick(2), Pick(2), Pick(2)],
            &[Pick(3), Pick(3)],
            &[Op(OP_SWAP), Op(OP_OVER)],
            &[Roll(3), Roll(3)],
            &[Roll(5), Roll(5)],
            &[Op(OP_SWAP), Op(OP_DROP)],
            &[Op(OP_DROP), Op(OP_DROP)],
            &[Op(OP_SWAP), Op(OP_SWAP)],
            &[Op(OP_ROT), Op(OP_ROT), Op(OP_ROT)],
            &[Pick(4), Op(OP_DROP)],
            &[Op(OP_SWAP), Op(OP_OVER), Op(OP_OVER), Op(OP_SWAP), Op(OP_SWAP), Op(OP_DROP), Op(OP_DROP)],
        ];
        let price = |moves: &[Move]| {
            let (mut stack, mut alt): (Vec<u32>, Vec<u32>) = ((0..8).collect(), Vec::new());
            let mut varops = 0;
            for &mv in moves {
                varops += shuffle_varops(mv, |_| write(32));
                shuffle_items(&mut stack, &mut alt, mv);
            }
            (stack, emit(moves, |_| &[]).len(), varops)
        };
        for run in runs {
            let tight = tighten(run.to_vec());
            let (before, after) = (price(run), price(&tight));
            assert_eq!(before.0, after.0, "{run:?}");
            assert!(after.1 < before.1 && after.2 < before.2, "{run:?}: {tight:?}");
        }
    }

    /// The varops priced for a greedy schedule are the ones Bitcoin Core charges: the greedy and the plain
    /// schedules of programs of 600 operations differ by as many varops there as here, and leave the same.
    #[test]
    #[ignore = "needs GSR_BITCOIN_UTIL"]
    fn consensus_charges_the_varops_priced_for_greedy_schedules() {
        let core = crate::evalscript::Core::new();
        for text in [mix(200), merkle(150)] {
            let program = Program::parse(&text).unwrap();
            let wide = program.wide().unwrap();
            let mut random = crate::evalscript::Random::new(5);
            let item = |v: &u32| (0..wide.spans[*v as usize]).map(|_| random.below(256) as u8).collect::<Vec<u8>>();
            let stack: Vec<Vec<u8>> = wide.input.0.iter().map(item).collect();
            let plain = wide.plain();
            let (plain_script, plain_varops) = (wide.code(&plain), wide.varops(&plain, 0));
            let left = core.run(&plain_script, &stack).expect("the plain schedule runs");
            for cost in [Cost::Bytes, Cost::Varops] {
                let found = schedule_greedy(&program, cost).unwrap();
                assert_eq!(core.run(&found.script, &stack).as_ref(), Ok(&left), "{cost:?}");
                let charged = |script: &[u8]| core.varops(script, &stack).expect("it runs") as i64;
                let priced = found.varops as i64 - plain_varops as i64;
                assert_eq!(charged(&found.script) - charged(&plain_script), priced, "{cost:?}");
                assert!(cost == Cost::Bytes || priced <= 0, "{priced}");
            }
        }
    }
}
