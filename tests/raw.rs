//! Raw operations: code that is not looked into, scheduled as an operation; code that reads a table; and the
//! peak of the items of a schedule.

mod generated;

use std::time::Instant;

use gsr::opcodes::Opcode;
use gsr::{
    assemble, schedule, schedule_for, schedule_greedy, schedule_greedy_within, schedule_within, Cost, Limits, Program,
    Scheduled, Value,
};

const OP_PICK: u8 = 0x79;
const OP_ROLL: u8 = 0x7a;

fn code(text: &str) -> Vec<u8> {
    assemble(text).unwrap()
}

fn all(program: &Program) -> Vec<Scheduled> {
    let mut found = Vec::new();
    for cost in [Cost::Bytes, Cost::Varops] {
        found.push(schedule_for(program, &[50], cost).unwrap());
        found.push(schedule_greedy(program, cost).unwrap());
    }
    found
}

/// The minimal push of a number from 0 on.
fn push(n: usize) -> Vec<u8> {
    match n {
        0 => vec![0x00],
        1..=16 => vec![0x50 + n as u8],
        _ => {
            let mut bytes: Vec<u8> = (n as u64).to_le_bytes().into_iter().collect();
            while bytes.last() == Some(&0) {
                bytes.pop();
            }
            if bytes.last().is_some_and(|&b| b & 0x80 != 0) {
                bytes.push(0);
            }
            [vec![bytes.len() as u8], bytes].concat()
        }
    }
}

/// The instructions of a script without macros: each opcode, with the data of a push skipped.
fn instructions(script: &[u8]) -> Vec<u8> {
    let (mut out, mut at) = (Vec::new(), 0);
    while at < script.len() {
        let op = script[at];
        let data = match op {
            0x01..=0x4b => op as usize,
            0x4c => 1 + script[at + 1] as usize,
            0x4d => 2 + u16::from_le_bytes([script[at + 1], script[at + 2]]) as usize,
            _ => 0,
        };
        out.push(op);
        at += 1 + data;
    }
    out
}

/// The most items on both stacks while `script` runs from `start` items, by the stack effect of each opcode,
/// both sides of a branch counted: the test's own count, for [`Scheduled::peak_items`].
fn simulated_peak(script: &[u8], start: usize) -> usize {
    let (mut h, mut most) = (start as i64, start as i64);
    let mut open: Vec<(i64, Option<i64>)> = Vec::new();
    for op in instructions(script) {
        match op {
            0x63 | 0x64 => {
                h -= 1;
                open.push((h, None));
            }
            0x67 => {
                let b = open.last_mut().unwrap();
                b.1 = Some(h);
                h = b.0;
            }
            0x68 => {
                let (start, first) = open.pop().unwrap();
                h = h.max(first.unwrap_or(start));
            }
            OP_PICK => {}
            OP_ROLL => h -= 1,
            _ => {
                let e = Opcode::from_u8(op).stack_effect().expect("a known effect");
                h += e.push as i64 + e.alt_push as i64 - e.pop as i64 - e.alt_pop as i64;
            }
        }
        most = most.max(h);
    }
    most as usize
}

/// A raw operation is scheduled like any other, its code written as it is: also code with a branch, with the
/// altstack, and with bytes that are copies and moves.
#[test]
fn schedules_raw_operations() {
    let text = "in a b c
out x y
raw t = a b : SWAP 2 PICK TOALTSTACK CAT FROMALTSTACK DROP
raw x = t c : DUP SIZE 32 EQUAL IF DROP SHA256 ELSE NIP HASH160 ENDIF
raw y = c t : 1 PICK CAT NIP ROT ROT 2DROP 0 0
raw = x : SIZE 0 GREATERTHAN VERIFY DROP
";
    let program = Program::parse(text).unwrap();
    assert!(program.searchable());
    for found in all(&program) {
        program.verify(&found.script).unwrap_or_else(|e| panic!("{}: {e}", found.text()));
        for body in ["SWAP 2 PICK TOALTSTACK CAT FROMALTSTACK DROP", "SIZE 0 GREATERTHAN VERIFY DROP"] {
            assert!(found.text().contains(body), "{}", found.text());
        }
    }
}

/// The check takes raw code only where its operands are on top in the order declared.
#[test]
fn raw_code_on_other_operands_fails() {
    let program = Program::parse("in a b\nout x\nraw x = a b : SWAP CAT\n").unwrap();
    program.verify(&code("SWAP CAT")).unwrap();
    let error = program.verify(&code("SWAP SWAP CAT")).unwrap_err();
    assert_eq!(error, "the script leaves the stack [raw[SWAP CAT](b, a)], not [x]");
    // code that looks like the raw code, run on the operands as ordinary instructions, is not it
    let program = Program::parse("in a b\nout x\nraw x = a b : CAT SHA256\n").unwrap();
    assert!(program.verify(&code("CAT SHA256")).is_ok());
    assert!(program.verify(&code("SWAP CAT SHA256")).is_err());
    assert!(program.verify(&code("CAT SHA256 SHA256")).is_err());
}

/// The same code on the same operands is one operation; on other operands, another.
#[test]
fn the_same_code_a_thousand_times() {
    let mut b = Program::builder();
    let mut x = b.input("x", None).unwrap();
    let k = b.input("k", None).unwrap();
    let body = code("OVER CAT SHA256 NIP");
    for _ in 0..1000 {
        x = b.apply_raw(&body, &[k, x], 1).unwrap().one().unwrap();
    }
    let again = b.apply_raw(&body, &[k, x], 1).unwrap().one().unwrap();
    assert_eq!(b.apply_raw(&body, &[k, x], 1).unwrap().one().unwrap(), again);
    b.output(&[again]);
    let program = b.finish().unwrap();
    assert_eq!(program.operations(), 1001);
    let found = schedule(&program, &[]).unwrap();
    program.verify(&found.script).unwrap();
    let raw = found.script.windows(body.len()).filter(|w| *w == body.as_slice()).count();
    assert_eq!(raw, 1001);
}

/// Raw code without operands that only pushes is a constant: pushed again where it is read if it is short.
#[test]
fn raw_constants() {
    let mut b = Program::builder();
    let a = b.input("a", None).unwrap();
    let five = b.apply_raw(&[0x55], &[], 1).unwrap().one().unwrap();
    let minus = b.apply_raw(&[0x4f], &[], 1).unwrap().one().unwrap();
    let x = b.apply("ADD", &[a, five]).unwrap().one().unwrap();
    let y = b.apply("ADD", &[x, five]).unwrap().one().unwrap();
    let z = b.apply("ADD", &[y, minus]).unwrap().one().unwrap();
    b.output(&[z]);
    let program = b.finish().unwrap();
    assert_eq!(schedule(&program, &[50]).unwrap().text(), "5 ADD 5 ADD 1NEGATE ADD");
}

/// About 5,000 raw operations of 50 to 2,000 bytes each are scheduled and checked in a few seconds.
#[test]
fn thousands_of_long_raw_operations() {
    let (program, operations) = long_raw(5000);
    let started = Instant::now();
    let found = schedule(&program, &[]).unwrap();
    let scheduled = started.elapsed();
    let started = Instant::now();
    program.verify(&found.script).unwrap();
    let checked = started.elapsed();
    eprintln!(
        "{operations} raw operations: {} bytes, scheduled in {scheduled:?}, checked in {checked:?}, {} items at most",
        found.script.len(),
        found.peak_items
    );
    assert!(scheduled.as_secs() < 20 && checked.as_secs() < 5, "{scheduled:?} {checked:?}");
}

/// A program of `count` raw operations with bodies of 50 to 2,000 bytes, each reading the last value and one of
/// the twelve before it, and some that only verify; with the number of operations.
fn long_raw(count: usize) -> (Program, usize) {
    let mut b = Program::builder();
    let mut values: Vec<Value> = (0..8).map(|i| b.input(&format!("x{i}"), None).unwrap()).collect();
    let mut seed = 7u64;
    let mut random = |n: u64| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };
    for i in 0..count {
        let n = values.len();
        let (p, q) = (values[n - 1], values[n - 1 - random(n.min(12) as u64) as usize]);
        let length = 50 + random(1950) as usize;
        // a body that takes two items and leaves their hash, padded with pushes that are dropped
        let mut body = code("CAT SHA256");
        while body.len() + 77 <= length {
            body.extend([0x4b]);
            body.extend((0..75).map(|j| (i + j) as u8));
            body.push(0x75);
        }
        body.extend(vec![0x61; length - body.len()]);
        if i % 7 == 6 {
            let check = [code("OVER SIZE NIP 32 EQUALVERIFY"), body.clone(), code("DROP")].concat();
            b.apply_raw(&check, &[p, q], 0).unwrap();
        } else {
            values.push(b.apply_raw(&body, &[p, q], 1).unwrap().one().unwrap());
        }
    }
    let last = *values.last().unwrap();
    b.output(&[last]);
    let program = b.finish().unwrap();
    let operations = program.operations();
    (program, operations)
}

/// A recorded program with raw operations is the program of its text, which reads back as the same.
#[test]
fn builder_and_text_agree() {
    let mut b = Program::builder();
    let a = b.input("a", Some("32")).unwrap();
    let c = b.input("c", None).unwrap();
    let x = b.apply_raw(&code("IF SHA256 ELSE HASH160 ENDIF"), &[a, c], 1).unwrap().one().unwrap();
    // bytes the text does not write as instructions: a push of one byte that is not the shortest
    let odd = b.apply_raw(&[0x4c, 0x01, 0x05, 0x7e, 0x7e], &[x, a], 1).unwrap().one().unwrap();
    let [p, q] = b.apply_raw(&code("DUP"), &[odd], 2).unwrap().take::<2>().unwrap();
    b.apply_raw(&code("EQUALVERIFY"), &[p, q], 0).unwrap();
    b.output(&[odd]);
    let text = b.to_text();
    assert_eq!(
        text,
        "in a:32 c\nout _v2\nraw _v1 = a c : IF SHA256 ELSE HASH160 ENDIF\nraw _v2 = _v1 a : hex:4c01057e7e\n\
         raw _v3 _v4 = _v2 : DUP\nraw = _v3 _v4 : EQUALVERIFY\n"
    );
    let recorded = b.finish().unwrap();
    let parsed = Program::parse(&text).unwrap();
    let found = schedule(&recorded, &[50]).unwrap();
    assert_eq!(found, schedule(&parsed, &[50]).unwrap());
    parsed.verify(&found.script).unwrap();
    // raw code must decode as instructions
    let mut b = Program::builder();
    let a = b.input("a", None).unwrap();
    assert!(b.apply_raw(&[0x4c], &[a], 1).unwrap_err().contains("raw instructions"));
}

/// The table and a raw operation that reads entry `i` of it: `<k> ADD PICK` with `k` the items between entry 0
/// and the index, then hashed with a value.
fn reading_program(entries: usize, reads: usize) -> Program {
    let mut b = Program::builder();
    let layout: Vec<Value> = (0..entries).rev().map(|j| b.input(&format!("t{j}"), None).unwrap()).collect();
    let mut acc = b.input("acc", None).unwrap();
    let s = b.input("s", None).unwrap();
    let mut entry_order = layout.clone();
    entry_order.reverse();
    let table = b.table("T", &entry_order).unwrap();
    let mask = if entries.is_power_of_two() { entries - 1 } else { entries.next_power_of_two() / 2 - 1 };
    let mut s = s;
    for r in 0..reads {
        let i = b.apply(&format!("{mask} AND"), &[s]).unwrap().one().unwrap();
        let read = |k: usize| [push(k), vec![0x93, OP_PICK]].concat();
        let read = move |k: usize| if k == 0 { vec![OP_PICK] } else { read(k) };
        let e = b.apply_raw_reading(table, read, &[i], 1).unwrap().one().unwrap();
        acc = b.apply("CAT SHA256", &[acc, e]).unwrap().one().unwrap();
        if r + 1 < reads {
            s = b.apply("1 RSHIFT", &[s]).unwrap().one().unwrap();
        } else {
            b.drop(&[s]).unwrap();
        }
    }
    b.output(&[acc]);
    b.finish().unwrap()
}

/// A raw operation that reads a table is written with its code for where the table lies, and the check takes
/// only that code there.
#[test]
fn raw_code_that_reads_a_table() {
    let program = reading_program(16, 3);
    for found in all(&program) {
        program.verify(&found.script).unwrap_or_else(|e| panic!("{}: {e}", found.text()));
        // the index is computed on top of the accumulator and the number: one or two items above the table
        assert!(found.text().contains("15 AND 2 ADD PICK") || found.text().contains("15 AND 1 ADD PICK"));
    }
    let found = schedule(&program, &[]).unwrap();
    let text = found.text();
    for (from, to) in [("2 ADD PICK", "3 ADD PICK"), ("2 ADD PICK", "1 ADD PICK"), ("2 ADD PICK", "PICK")] {
        let changed = text.replacen(from, to, 1);
        assert_ne!(changed, text);
        assert!(program.verify(&code(&changed)).is_err(), "{changed}");
    }
}

/// The windows leave the table where it is: every instruction of the script runs above it.
#[test]
fn windows_never_move_the_table() {
    let program = reading_program(16, 120);
    assert!(program.operations() > 300);
    for cost in [Cost::Bytes, Cost::Varops] {
        let found = schedule_for(&program, &[], cost).unwrap();
        program.verify(&found.script).unwrap();
        let table: String = (0..16).rev().map(|j| format!("t{j} ")).collect();
        let listing = program.trace(&found.script).unwrap();
        // up to the last read: after it the table is dropped
        let rows: Vec<&str> = listing.lines().skip(1).collect();
        let last = rows.iter().rposition(|r| r.split("  ").next().unwrap().ends_with("PICK")).unwrap();
        for &row in &rows[..last] {
            let stack = row.split_once("  ").map_or(row, |r| r.1).trim_start();
            assert!(stack.starts_with(table.trim_end()), "{row}");
        }
    }
}

/// A table of 513 entries read by 200 raw operations.
#[test]
fn a_table_of_513_entries() {
    let program = reading_program(513, 200);
    let started = Instant::now();
    let found = schedule(&program, &[]).unwrap();
    program.verify(&found.script).unwrap();
    eprintln!("513 entries, 200 reads: {} bytes in {:?}", found.script.len(), started.elapsed());
    assert!(found.peak_items >= 515 && found.peak_items < 530, "{}", found.peak_items);
}

/// `peak_items` is the most items the script holds, by the test's own count, for the search, the greedy
/// scheduler and the windows, with hints and raw code that branches.
#[test]
fn the_peak_is_the_most_items() {
    let mut texts = vec![
        generated::merkle(8),
        generated::merkle(60),
        generated::mix(50),
        generated::remainders(30, false),
        "in a b c\nout x\nraw t = a b : DUP IF 1 2 3 DROP DROP DROP ELSE 1 DROP ENDIF CAT\nx = t c : CAT\n".into(),
    ];
    texts.push(generated::verifier(400));
    for text in &texts {
        let program = Program::parse(text).unwrap();
        let inputs = text.lines().find(|l| l.starts_with("in ")).unwrap()[3..].split_whitespace();
        let inputs = inputs.filter(|w| *w != "|").count();
        let start = |found: &Scheduled| inputs + found.hints.len();
        for found in all(&program) {
            assert_eq!(found.peak_items, simulated_peak(&found.script, start(&found)), "{}", found.text());
        }
    }
}

/// With a limit on the items, the schedule keeps to it where a schedule compared does, and otherwise has the
/// fewest items of those compared.
#[test]
fn keeps_to_a_limit_on_the_items() {
    let text = generated::verifier(1000);
    let program = Program::parse(&text).unwrap();
    let free = schedule_greedy(&program, Cost::Bytes).unwrap();
    let none = schedule_greedy_within(&program, Cost::Bytes, Limits::default()).unwrap();
    assert_eq!(free, none);
    // no limit is ever below the inputs: the fewest items any schedule compared has
    let tight = schedule_greedy_within(&program, Cost::Bytes, Limits { max_items: Some(1) }).unwrap();
    assert!(tight.peak_items <= free.peak_items);
    program.verify(&tight.script).unwrap();
    let limited = schedule_within(&program, &[], Cost::Bytes, Limits { max_items: Some(tight.peak_items) }).unwrap();
    assert!(limited.peak_items <= tight.peak_items, "{} {}", limited.peak_items, tight.peak_items);
    program.verify(&limited.script).unwrap();
}

/// Raw code that is also a copy the scheduler writes before it: the check reads the script the way that passes.
#[test]
fn raw_code_that_looks_like_a_copy() {
    let program = Program::parse("in a\nout a x y\nraw x y = a : DUP\n").unwrap();
    for found in all(&program) {
        assert_eq!(found.text(), "DUP DUP");
        program.verify(&found.script).unwrap();
    }
    // the other reading of the same bytes leaves other items
    let program = Program::parse("in a\nout x y y\nraw x y = a : DUP\n").unwrap();
    for found in all(&program) {
        assert_eq!(found.text(), "DUP DUP");
        program.verify(&found.script).unwrap();
    }
}

/// Raw code that takes hints, among ordinary hints: `y` takes `q r` off the altstack, `c` reads `s` as usual.
const TAKES: &str = "in a b
out c d
hint q r s:8
x = a b : ADD
raw y = x | q r : FROMALTSTACK ADD FROMALTSTACK ADD
c = y s : MUL
raw d = b : 1ADD
";

fn hints(found: &Scheduled) -> Vec<&str> {
    found.hints.iter().map(String::as_str).collect()
}

/// Wherever the schedule runs raw code that takes hints, they lie on top of the altstack in order, and the script
/// passes with the hints placed as the schedule lists them, not in another order.
#[test]
fn raw_code_takes_its_hints_in_order() {
    let program = Program::parse(TAKES).unwrap();
    assert!(!program.searchable());
    let limited = schedule_within(&program, &[50], Cost::Bytes, Limits { max_items: Some(4) }).unwrap();
    for found in all(&program).into_iter().chain([limited]) {
        let order = hints(&found);
        let at = |h: &str| order.iter().position(|o| *o == h).unwrap();
        assert_eq!(at("r"), at("q") + 1, "{order:?}");
        let placed = program.with_hints(&order).unwrap();
        placed.verify(&found.script).unwrap_or_else(|e| panic!("{}: {e}", found.text()));
        assert!(found.text().contains("FROMALTSTACK ADD FROMALTSTACK ADD"), "{}", found.text());
        assert_eq!(found.peak_items, simulated_peak(&found.script, 5), "{}", found.text());
        // the other order that keeps `q r` together
        let other: Vec<&str> = match order[0] {
            "s" => vec!["q", "r", "s"],
            _ => vec!["s", "q", "r"],
        };
        assert!(program.with_hints(&other).unwrap().verify(&found.script).is_err());
    }
    // a program placed in any order that keeps them together schedules and passes
    for order in [["q", "r", "s"], ["s", "q", "r"]] {
        let placed = program.with_hints(&order).unwrap();
        for found in all(&placed) {
            assert_eq!(hints(&found), order);
            placed.verify(&found.script).unwrap_or_else(|e| panic!("{order:?} {}: {e}", found.text()));
        }
    }
}

/// The hints of one raw operation are placed next to each other, the first on top.
#[test]
fn places_the_hints_raw_code_takes_together() {
    let program = Program::parse(TAKES).unwrap();
    for order in [["q", "s", "r"], ["r", "q", "s"], ["s", "r", "q"]] {
        let error = program.with_hints(&order).err().unwrap();
        assert_eq!(error, "the hints q r are taken by one raw operation: place them next to each other, in that order");
    }
}

#[test]
fn refuses_wrong_hints_of_raw_code() {
    let err = |text: &str| Program::parse(text).err().unwrap_or_else(|| panic!("no error for {text}"));
    let start = "in a\nout x\nhint q r\n";
    let wrong = [
        ("raw x = a | b : FROMALTSTACK ADD\n", "b is not defined"),
        ("raw x = | a : FROMALTSTACK ADD\nraw = q r : 2DROP\n", "a is not a hint"),
        ("raw x = a | q q : FROMALTSTACK ADD\nraw = r : DROP\n", "the hint q is taken twice"),
        ("y = q : 1ADD\nraw x = a y | q r : FROMALTSTACK FROMALTSTACK 2DROP ADD\n", "the hint q is read before"),
        ("raw x = a | q r : FROMALTSTACK FROMALTSTACK 2DROP\ny = x q : ADD\ndrop y\n", "taken by raw code and read"),
        (
            "raw y = a | q r : FROMALTSTACK FROMALTSTACK 2DROP\nraw x = y | q r : FROMALTSTACK FROMALTSTACK 2DROP\n",
            "the hint q is read before",
        ),
    ];
    for (lines, message) in wrong {
        let error = err(&format!("{start}{lines}"));
        assert!(error.contains(message), "{lines}: {error}");
    }
    let error = err("in a\nout x q\nhint q\nraw x = a | q : FROMALTSTACK ADD\n");
    assert!(error.contains("the hint q is taken by raw code: it is no output"), "{error}");
    let error = err("in a | k\nout x | k\nhint q\nraw x = a | q : FROMALTSTACK ADD\ny = k : 1ADD\ndrop y\n");
    assert!(error.contains("keeps its altstack inputs where they are"), "{error}");
    let error = err("in a c\nout x\nhint q\nif c\nraw x = a | q : FROMALTSTACK ADD\nend\n");
    assert!(error.contains("inside a branch is not done yet"), "{error}");
    // altstack inputs that stay where they are are no matter
    let program = Program::parse("in a | k\nout x | k\nhint q\nraw x = a | q : FROMALTSTACK ADD\n").unwrap();
    for found in all(&program) {
        program.with_hints(&hints(&found)).unwrap().verify(&found.script).unwrap();
    }
}

/// The text the builder writes holds the hints after `|`, and reads as the same program; the same code on the
/// same operands with other hints is another operation.
#[test]
fn records_raw_code_that_takes_hints() {
    let mut b = Program::builder();
    let a = b.input("a", None).unwrap();
    let (q, r) = (b.hint("q", Some("8")).unwrap(), b.hint("r", None).unwrap());
    let body = code("FROMALTSTACK ADD");
    let x = b.apply_raw_hinted(&body, &[a], &[q], 1).unwrap().one().unwrap();
    let y = b.apply_raw_hinted(&body, &[a], &[r], 1).unwrap().one().unwrap();
    assert_ne!(x, y);
    assert!(b.apply_raw_hinted(&body, &[a], &[a], 1).unwrap_err().contains("a is not a hint"));
    let mut b = Program::builder();
    let a = b.input("a", None).unwrap();
    let (q, r) = (b.hint("q", Some("8")).unwrap(), b.hint("r", None).unwrap());
    let x = b.apply_raw_hinted(&body, &[a], &[q], 1).unwrap().one().unwrap();
    let y = b.apply_raw_hinted(&code("FROMALTSTACK"), &[], &[r], 1).unwrap().one().unwrap();
    let z = b.apply("CAT", &[x, y]).unwrap().one().unwrap();
    b.output(&[z]);
    let text = b.to_text();
    assert_eq!(
        text,
        "in a\nout _v3\nhint q:8\nhint r\nraw _v1 = a | q : FROMALTSTACK ADD\nraw _v2 = | r : FROMALTSTACK\n\
         _v3 = _v1 _v2 : CAT\n"
    );
    let (recorded, parsed) = (b.finish().unwrap(), Program::parse(&text).unwrap());
    for cost in [Cost::Bytes, Cost::Varops] {
        let found = schedule_for(&recorded, &[50], cost).unwrap();
        assert_eq!(found, schedule_for(&parsed, &[50], cost).unwrap());
        parsed.with_hints(&hints(&found)).unwrap().verify(&found.script).unwrap();
    }
}

/// A few thousand raw operations that take hints, among ordinary operations and hints, are scheduled and checked
/// in seconds.
#[test]
fn thousands_of_raw_operations_that_take_hints() {
    let mut text = String::from("in x0 k\nout x3000 k\n");
    for i in 0..3000 {
        let (q, r, s) = (format!("q{i}"), format!("r{i}"), format!("s{i}"));
        text += &format!("hint {q} {r} {s}\n");
        text += &format!("raw t{i} = x{i} k | {q} {r} : FROMALTSTACK ADD FROMALTSTACK ADD ADD\n");
        text += &format!("u{i} = t{i} {s} : MUL\n");
        text += &format!("x{} = u{i} x{i} : ADD\n", i + 1);
    }
    let program = Program::parse(&text).unwrap();
    let started = Instant::now();
    let found = schedule(&program, &[]).unwrap();
    let scheduled = started.elapsed();
    let started = Instant::now();
    program.with_hints(&hints(&found)).unwrap().verify(&found.script).unwrap();
    let checked = started.elapsed();
    eprintln!(
        "3000 raw operations that take hints: {} bytes, scheduled in {scheduled:?}, checked in {checked:?}",
        found.script.len()
    );
    assert!(scheduled.as_secs() < 20 && checked.as_secs() < 5, "{scheduled:?} {checked:?}");
}
