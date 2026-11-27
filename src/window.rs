//! Greedy schedules improved window by window: the stack code of a program above the limits of the search.
//!
//! The greedy schedule is cut into windows of 12 operations. Each window, with the stacks it starts and
//! ends with fixed, is a program of its own: its inputs are the items it reaches on entry (the frame), its outputs
//! the same items on exit, its operations the ones it runs and the pushes of the values it may push again. The
//! search schedules it with the greedy moves as the bound, and a cheaper result takes their place. As every window
//! ends in the same stacks as before, the windows are searched at once and put back together. A second pass with
//! the boundaries half a window further on improves on what the first left at its cuts.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::greedy::{greedy_within, Run, Wide};
use crate::schedule::{
    peak, searched_code, shuffle_items, Compact, Cost, Kind, Move, Program, Scheduled, OP_2DROP, OP_2DUP, OP_2OVER,
    OP_2ROT, OP_2SWAP, OP_3DUP, OP_DROP, OP_DUP, OP_FROMALTSTACK, OP_NIP, OP_OVER, OP_ROT, OP_SWAP, OP_TOALTSTACK,
    OP_TUCK,
};

/// The operations that run once in a window. A window whose program the search does not take is halved, down to
/// `SMALLEST`; below that its greedy moves stay. Of 8 to 40 operations, 12 gained the most on generated
/// programs: the search finds less in a longer window, as it does in a longer program.
pub(crate) const WINDOW: usize = 12;
const SMALLEST: usize = 4;
/// The beam the search keeps in each window: 30 found about as much as 100, in a third of the time.
pub(crate) const BEAM: usize = 30;
/// The most items a frame may hold, on both stacks: the search takes longer the more there are.
const FRAME: usize = 48;

/// [`schedule_greedy`](crate::schedule_greedy) improved window by window, for the least `cost` with `substituted`
/// varops more for every instruction; with the varops of the copies, moves and pushes, that charge included, and
/// the moves. Falls back to the greedy result if the improved one does not pass [`Program::verify`].
pub(crate) fn schedule_long(
    program: &Program,
    cost: Cost,
    substituted: u64,
    max: Option<usize>,
) -> Result<(Scheduled, u64, Vec<Move>), String> {
    let first = greedy_within(program.wide()?, cost, substituted, max);
    improve_greedy(program, first, cost, substituted, max)
}

/// `first`, moves of `program`, improved window by window, as [`schedule_long`] does.
pub(crate) fn improve_greedy(
    program: &Program,
    first: Vec<Move>,
    cost: Cost,
    substituted: u64,
    max: Option<usize>,
) -> Result<(Scheduled, u64, Vec<Move>), String> {
    let wide = program.wide()?;
    let improved = improve_within(wide, &first, cost, substituted, WINDOW, BEAM, max);
    let plain_bytes = wide.code(&wide.plain()).len();
    let scheduled = |moves: Vec<Move>| {
        let script = wide.code(&moves);
        program.verify(&script)?;
        let hints = program.queue().to_vec();
        let (varops, peak_items) = (wide.varops(&moves, 0), wide.peak(&moves));
        let found = Scheduled { varops, script, plain_bytes, tried: Vec::new(), hints, peak_items };
        Ok::<_, String>((found, wide.varops(&moves, substituted), moves))
    };
    scheduled(improved)
        .or_else(|_| scheduled(first))
        .map_err(|e| format!("internal error, the greedy schedule is wrong: {e}"))
}

/// `moves` with each window of `window` operations replaced by what the search finds cheaper at `beam`, in two
/// passes: one with cuts every `window` operations, and one with them half a window further on.
#[cfg(test)]
pub(crate) fn improve(
    wide: &Wide,
    moves: &[Move],
    cost: Cost,
    substituted: u64,
    window: usize,
    beam: usize,
) -> Vec<Move> {
    improve_within(wide, moves, cost, substituted, window, beam, None)
}

/// [`improve`], keeping to `max` items where the moves of a window do: a window's result that has more items at
/// some point than `max` and than its greedy moves is left out.
pub(crate) fn improve_within(
    wide: &Wide,
    moves: &[Move],
    cost: Cost,
    substituted: u64,
    window: usize,
    beam: usize,
    max: Option<usize>,
) -> Vec<Move> {
    let window = window.max(SMALLEST);
    let first = pass(wide, moves, &cuts(wide, moves, window, window), cost, substituted, beam, max);
    pass(wide, &first, &cuts(wide, &first, window, window / 2), cost, substituted, beam, max)
}

/// The places in `moves` that a pass cuts at: the start, after operation `first` (counting those that run
/// once), and every `window` operations further, and the end.
fn cuts(wide: &Wide, moves: &[Move], window: usize, first: usize) -> Vec<usize> {
    let mut cuts = vec![0];
    let mut ran = 0;
    for (at, &mv) in moves.iter().enumerate() {
        if matches!(mv, Move::Line(i) if !wide.lines[i as usize].repeatable) {
            ran += 1;
            if ran >= first && (ran - first) % window == 0 {
                cuts.push(at + 1);
            }
        }
    }
    if cuts.last() != Some(&moves.len()) {
        cuts.push(moves.len());
    }
    cuts
}

/// A window of a schedule as a program of its own: the moves `from..to`, and in the program's own indices the
/// operations of the wide program it runs (`lines`) and the greedy moves.
struct Window {
    from: usize,
    to: usize,
    program: Compact,
    lines: Vec<u32>,
    moves: Vec<Move>,
    /// For a program with tables, or with a limit on the items, the stacks it starts with: the search writes each
    /// read with the `<k>` of the greedy moves, and what it finds is measured again from here.
    entry: Option<Run>,
}

/// One pass: the windows between `cuts` searched in parallel, each cheaper result in place of its moves.
fn pass(
    wide: &Wide,
    moves: &[Move],
    cuts: &[usize],
    cost: Cost,
    substituted: u64,
    beam: usize,
    max: Option<usize>,
) -> Vec<Move> {
    let windows = windows(wide, moves, cuts, max.is_some());
    let found = search(&windows, cost, substituted, beam);
    let mut out = Vec::with_capacity(moves.len());
    let mut at = 0;
    for (w, found) in windows.iter().zip(found) {
        let Some(better) = found.filter(|better| fits(w, better)) else { continue };
        let better: Vec<Move> = better
            .iter()
            .map(|&mv| match mv {
                Move::Line(i) => Move::Line(w.lines[i as usize]),
                mv => mv,
            })
            .collect();
        if let (Some(entry), false) = (&w.entry, wide.tables.is_empty()) {
            let measure = |moves: &[Move]| wide.measure_from(entry, moves, cost, substituted);
            if measure(&better) >= measure(&moves[w.from..w.to]) {
                continue;
            }
        }
        if let (Some(entry), Some(max)) = (&w.entry, max) {
            let start = entry.stack.len() + entry.alt.len();
            let items = |moves: &[Move]| peak(start, moves, &wide.lines);
            if items(&better) > max.max(items(&moves[w.from..w.to])) {
                continue;
            }
        }
        out.extend(&moves[at..w.from]);
        out.extend(better);
        at = w.to;
    }
    out.extend(&moves[at..]);
    out
}

/// Searches each window, on as many threads as there are processors.
fn search(windows: &[Window], cost: Cost, substituted: u64, beam: usize) -> Vec<Option<Vec<Move>>> {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get()).min(windows.len()).max(1);
    let next = AtomicUsize::new(0);
    let mut found: Vec<Option<Vec<Move>>> = vec![None; windows.len()];
    let done: Vec<Vec<(usize, Option<Vec<Move>>)>> = std::thread::scope(|s| {
        let next = &next;
        let runs: Vec<_> = (0..workers)
            .map(|_| {
                s.spawn(move || {
                    let mut done = Vec::new();
                    loop {
                        let k = next.fetch_add(1, Ordering::Relaxed);
                        let Some(w) = windows.get(k) else { break done };
                        done.push((k, w.program.improve(&w.moves, beam, cost, substituted)));
                    }
                })
            })
            .collect();
        runs.into_iter().map(|run| run.join().expect("window thread panicked")).collect()
    });
    for (k, moves) in done.into_iter().flatten() {
        found[k] = moves;
    }
    found
}

/// The windows between `cuts` whose programs the search takes, halving those it does not.
fn windows(wide: &Wide, moves: &[Move], cuts: &[usize], keep: bool) -> Vec<Window> {
    let pushes = wide.pushes();
    let mut run = Run::new(wide);
    let mut out = Vec::new();
    for span in cuts.windows(2) {
        split(wide, &pushes, moves, (span[0], span[1]), &run, keep, &mut out);
        for &mv in &moves[span[0]..span[1]] {
            run.apply(wide, mv);
        }
    }
    out
}

/// Adds the window of `moves[from..to]` that starts with `stacks`, or, if the search does not take it, the
/// windows of its two halves.
fn split(
    wide: &Wide,
    pushes: &[u32],
    moves: &[Move],
    (from, to): (usize, usize),
    stacks: &Run,
    keep: bool,
    out: &mut Vec<Window>,
) {
    if let Some(window) = Window::new(wide, pushes, moves, (from, to), stacks, keep) {
        out.push(window);
        return;
    }
    let once: Vec<usize> = (from..to).filter(|&at| runs_once(wide, moves[at])).collect();
    if once.len() < 2 * SMALLEST {
        return;
    }
    let middle = once[once.len() / 2 - 1] + 1;
    split(wide, pushes, moves, (from, middle), stacks, keep, out);
    let mut run = stacks.clone();
    for &mv in &moves[from..middle] {
        run.apply(wide, mv);
    }
    split(wide, pushes, moves, (middle, to), &run, keep, out);
}

impl Window {
    /// The window of `moves[from..to]` that starts with `stacks`, if the search takes its program: at most 128
    /// operations, 250 values and `FRAME` items, no pin of a table and no pinned item in the frame.
    fn new(
        wide: &Wide,
        pushes: &[u32],
        moves: &[Move],
        (from, to): (usize, usize),
        stacks: &Run,
        keep: bool,
    ) -> Option<Window> {
        let (stack, alt) = (&stacks.stack[..], &stacks.alt[..]);
        // the frame: the lowest items of either stack the moves reach; and the `<k>` of each read of a table
        let mut run = stacks.clone();
        let (mut low, mut alt_low) = (stack.len(), alt.len());
        let mut offsets: HashMap<u32, usize> = HashMap::new();
        for &mv in &moves[from..to] {
            let (st, al) = (&run.stack, &run.alt);
            low = low.min(st.len() - reach(wide, mv));
            match mv {
                Move::Op(OP_TOALTSTACK) => alt_low = alt_low.min(al.len()),
                Move::Op(OP_FROMALTSTACK) => alt_low = alt_low.min(al.len() - 1),
                Move::Line(i) if matches!(wide.lines[i as usize].kind, Kind::Pin(_)) => return None,
                // raw code that takes hints keeps its greedy moves, which take them in order
                Move::Line(i) if wide.lines[i as usize].takes() => return None,
                _ => {}
            }
            if let (Move::Line(i), Some(k)) = (mv, run.apply(wide, mv)) {
                offsets.insert(i, k);
            }
        }
        if stack.len() - low + alt.len() - alt_low > FRAME || stacks.pins[low..].iter().any(|&p| p != u32::MAX) {
            return None;
        }
        let (st, al) = (&run.stack, &run.alt);
        let entry = (&stack[low..], &alt[alt_low..]);
        let exit = (&st[low..], &al[alt_low..]);
        // the operations: the ones it runs, in the order it runs them, and a push of each value it may push again
        let mut lines: Vec<u32> = Vec::new();
        for &mv in &moves[from..to] {
            if let Move::Line(i) = mv {
                if !lines.contains(&i) {
                    lines.push(i);
                }
            }
        }
        let read = lines.iter().flat_map(|&i| wide.lines[i as usize].operands.iter());
        let reachable: Vec<u32> =
            entry.0.iter().chain(entry.1).chain(exit.0).chain(exit.1).chain(read).copied().collect();
        for v in reachable {
            let push = pushes[v as usize];
            if wide.repeatable[v as usize] && push != u32::MAX && !lines.contains(&push) {
                lines.push(push);
            }
        }
        // the values, numbered as the wide program numbers its own: inputs, operations, outputs
        let mut index: HashMap<u32, u32> = HashMap::new();
        let mut values: Vec<u32> = Vec::new();
        let ops =
            lines.iter().flat_map(|&i| wide.lines[i as usize].operands.iter().chain(&wide.lines[i as usize].results));
        for &v in entry.0.iter().chain(entry.1).chain(ops).chain(exit.0).chain(exit.1) {
            index.entry(v).or_insert_with(|| {
                values.push(v);
                values.len() as u32 - 1
            });
        }
        let number = |items: &[u32]| items.iter().map(|v| index[v]).collect::<Vec<u32>>();
        let (input, output) = ((number(entry.0), number(entry.1)), (number(exit.0), number(exit.1)));
        let mut renumbered: Vec<_> = lines.iter().map(|&i| wide.lines[i as usize].renumber(|v| index[&v])).collect();
        // a read of a table, to the search, is its instructions with the `<k>` of the greedy moves
        for (line, i) in renumbered.iter_mut().zip(&lines) {
            if let Some(&k) = offsets.get(i) {
                if let Kind::Read(_) = line.kind {
                    line.instructions += 2 * u64::from(k > 0);
                    line.varops = crate::schedule::BASE * line.instructions;
                }
                line.code = wide.read_code(*i, k);
                line.kind = Kind::Plain;
                if let Kind::RawRead(..) = wide.lines[*i as usize].kind {
                    line.kind = Kind::Raw;
                }
            }
            // long raw code is searched as short: it runs once in every schedule
            line.code = searched_code(&line.code, line.kind, line.repeatable);
        }
        let part = Wide {
            input,
            output,
            lines: renumbered,
            repeatable: values.iter().map(|&v| wide.repeatable[v as usize]).collect(),
            spans: values.iter().map(|&v| wide.spans[v as usize]).collect(),
            hints: Vec::new(),
            tables: Vec::new(),
            readings: Vec::new(),
        };
        let program = Compact::of(&part)?;
        let local = |i: u32| lines.iter().position(|&l| l == i).expect("an operation of the window") as u32;
        let moves = moves[from..to]
            .iter()
            .map(|&mv| match mv {
                Move::Line(i) => Move::Line(local(i)),
                mv => mv,
            })
            .collect();
        let entry = (keep || !wide.tables.is_empty()).then(|| stacks.clone());
        Some(Window { from, to, program, lines, moves, entry })
    }
}

/// Whether `better`, the window's replacement in its own numbering, does what the window's moves do: from the
/// stacks they start with, each operation that runs once runs once, with operands in an order it takes, and the
/// stacks end the same.
fn fits(w: &Window, better: &[Move]) -> bool {
    let program = &w.program;
    let (mut stack, mut alt) = program.input.clone();
    let mut ran = vec![0usize; program.lines.len()];
    for &mv in better {
        match mv {
            Move::Line(i) => {
                let line = &program.lines[i as usize];
                let n = stack.len();
                if n < line.operands.len() || !line.arrangements.iter().any(|a| stack[n - a.len()..] == a[..]) {
                    return false;
                }
                stack.truncate(n - line.operands.len());
                stack.extend(&line.results);
                ran[i as usize] += 1;
            }
            mv => {
                if stack.len() < reach_shuffle(mv) || (mv == Move::Op(OP_FROMALTSTACK) && alt.is_empty()) {
                    return false;
                }
                shuffle_items(&mut stack, &mut alt, mv);
            }
        }
    }
    let once = program.lines.iter().zip(&ran).all(|(l, &r)| l.repeatable || r == 1);
    once && (stack, alt) == program.output
}

/// Whether `mv` runs an operation that runs once.
fn runs_once(wide: &Wide, mv: Move) -> bool {
    matches!(mv, Move::Line(i) if !wide.lines[i as usize].repeatable)
}

/// How many items from the top of the stack `mv` reads or changes.
fn reach(wide: &Wide, mv: Move) -> usize {
    match mv {
        Move::Line(i) => wide.lines[i as usize].operands.len(),
        mv => reach_shuffle(mv),
    }
}

/// How many items from the top of the stack a copy or a move reads or changes.
fn reach_shuffle(mv: Move) -> usize {
    match mv {
        Move::Pick(d) | Move::Roll(d) => d as usize + 1,
        Move::Op(OP_FROMALTSTACK) => 0,
        Move::Op(OP_DUP | OP_DROP | OP_TOALTSTACK) => 1,
        Move::Op(OP_OVER | OP_2DUP | OP_TUCK | OP_SWAP | OP_2DROP | OP_NIP) => 2,
        Move::Op(OP_3DUP | OP_ROT) => 3,
        Move::Op(OP_2OVER | OP_2SWAP) => 4,
        Move::Op(OP_2ROT) => 6,
        Move::Op(_) | Move::Line(_) => unreachable!("not a copy or a move"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::greedy::greedy;
    use crate::greedy::tests::{merkle, mix, random_program};

    /// Searched window by window, a greedy schedule passes the check and is never worse by the cost asked for,
    /// with or without a charge for every instruction; and it is often better.
    #[test]
    fn windows_are_never_worse_than_the_greedy() {
        let mut texts: Vec<String> = (0..300).map(random_program).collect();
        texts.extend([mix(60), merkle(40)]);
        let mut better = 0;
        for text in &texts {
            let Ok(program) = Program::parse(text) else { continue };
            let wide = program.wide().unwrap();
            for cost in [Cost::Bytes, Cost::Varops] {
                for substituted in [0, 300] {
                    let first = greedy(wide, cost, substituted);
                    let improved = improve(wide, &first, cost, substituted, WINDOW, BEAM);
                    program.verify(&wide.code(&improved)).unwrap_or_else(|e| panic!("{e}\n{text}"));
                    let after = wide.measure(&improved, cost, substituted);
                    let before = wide.measure(&first, cost, substituted);
                    assert!(after <= before, "{cost:?} {substituted}\n{text}");
                    better += usize::from(after < before);
                }
            }
        }
        assert!(better > 300, "{better}");
    }
}
