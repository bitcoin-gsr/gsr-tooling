//! Hints: inputs whose place the scheduler chooses. They wait on the altstack, above its inputs, in the order they
//! are read, so that each is one `OP_FROMALTSTACK` away; once that order is chosen the program is an ordinary one
//! with more altstack inputs (`Program::with_hints`), and is scheduled as one.
//!
//! The order comes from the greedy scheduler, which takes a hint off the altstack when a tree first reads it:
//! the cheapest of its schedules, and of the plain schedule with the hints in the order the operations as written
//! read them, gives the order. A program within the limits of the search is then searched with that order, and
//! again, at most [`ROUNDS`] times, with the order in which the best schedule so far first reads the hints and
//! with that of the operations as written, keeping the cheapest.

use crate::greedy::{greedy_reading, over, Wide};
use crate::schedule::{schedule_moves, Cost, Move, Program, Scheduled};
use crate::window::improve_greedy;

/// The searches after the first, each with another order of the hints.
const ROUNDS: usize = 2;

/// A greedy or plain schedule: what it costs, the order of the hints, its moves, and the program with the hints
/// in that order.
type Candidate = (((bool, usize), (u64, u64)), Vec<String>, Vec<Move>, Program);

/// A schedule of a program whose hints are not placed, for the least `cost` with `substituted` varops more for
/// every instruction: with the charged varops and the moves. With `greedy` the greedy result alone.
pub(crate) fn schedule_hinted(
    program: &Program,
    beams: &[usize],
    cost: Cost,
    substituted: u64,
    greedy: bool,
    max: Option<usize>,
) -> Result<(Scheduled, u64, Vec<Move>), String> {
    let wide = program.wide()?;
    let order_of = |values: &[u32]| order(program, wide, values);
    let measure = |placed: &Program, moves: &[Move]| {
        placed.wide().map(|w| (over(|| w.peak(moves), max), w.measure(moves, cost, substituted)))
    };
    // the greedy schedules, each with the order it reads the hints in, and the plain one with the order written
    let mut best: Option<Candidate> = None;
    let mut consider = |order: Vec<String>, moves: Option<Vec<Move>>| -> Result<(), String> {
        let placed = place(program, &order)?;
        let moves = moves.map_or_else(|| placed.wide().map(Wide::plain), Ok)?;
        let key = measure(&placed, &moves)?;
        if best.as_ref().map_or(true, |b| key < b.0) {
            best = Some((key, order, moves, placed));
        }
        Ok(())
    };
    for (moves, read) in greedy_reading(wide) {
        consider(order_of(&read), Some(moves))?;
    }
    let written = order_of(&first_reads(wide, wide.lines.iter().enumerate().map(|(i, _)| Move::Line(i as u32))));
    consider(written.clone(), None)?;
    let (_, order, moves, placed) = best.expect("a schedule");
    if greedy {
        let w = placed.wide()?;
        let script = w.code(&moves);
        placed.verify(&script).map_err(|e| format!("internal error, the greedy schedule is wrong: {e}"))?;
        let plain_bytes = w.code(&w.plain()).len();
        let (varops, peak_items) = (w.varops(&moves, 0), w.peak(&moves));
        let found = Scheduled { varops, script, plain_bytes, tried: Vec::new(), hints: order, peak_items };
        return Ok((found, w.varops(&moves, substituted), moves));
    }
    if !placed.searchable() {
        return improve_greedy(&placed, moves, cost, substituted, max);
    }
    // the search, with the order of the greedy, then with the orders its schedules read the hints in
    let key = |found: &(Scheduled, u64, Vec<Move>)| {
        let measured = match cost {
            Cost::Bytes => (found.0.script.len() as u64, found.1),
            Cost::Varops => (found.1, found.0.script.len() as u64),
        };
        (over(|| found.0.peak_items, max), measured)
    };
    let mut found = schedule_moves(&placed, beams, cost, substituted, max)?;
    let mut tried = vec![order];
    let mut next = vec![order_of(&first_reads(wide, found.2.iter().copied())), written];
    for _ in 0..ROUNDS {
        let Some(order) = next.iter().find(|o| !tried.contains(o)).cloned() else { break };
        let again = schedule_moves(&place(program, &order)?, beams, cost, substituted, max)?;
        next.push(order_of(&first_reads(wide, again.2.iter().copied())));
        tried.push(order);
        if key(&again) < key(&found) {
            found = again;
        }
    }
    Ok(found)
}

/// The program with its hints in `order`.
fn place(program: &Program, order: &[String]) -> Result<Program, String> {
    program.with_hints(&order.iter().map(String::as_str).collect::<Vec<_>>())
}

/// The names of the hints whose values are `values`, then those of the hints not among them in the order declared.
fn order(program: &Program, wide: &Wide, values: &[u32]) -> Vec<String> {
    let names: std::collections::HashMap<u32, &String> = wide.hints.iter().copied().zip(program.hints()).collect();
    let name = |v: u32| names.get(&v).map(|&n| n.clone());
    let mut order: Vec<String> = values.iter().filter_map(|&v| name(v)).collect();
    for hint in program.hints() {
        if !order.contains(hint) {
            order.push(hint.clone());
        }
    }
    order
}

/// The hints in the order the operations of `moves` first read them.
fn first_reads(wide: &Wide, moves: impl Iterator<Item = Move>) -> Vec<u32> {
    let mut seen = vec![false; wide.repeatable.len()];
    for &v in &wide.hints {
        seen[v as usize] = true;
    }
    let mut reads = Vec::new();
    for mv in moves {
        if let Move::Line(i) = mv {
            let line = &wide.lines[i as usize];
            for &v in line.operands.iter().chain(&line.hints) {
                if std::mem::replace(&mut seen[v as usize], false) {
                    reads.push(v);
                }
            }
        }
    }
    reads
}
