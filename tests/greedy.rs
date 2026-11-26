//! `gsr::schedule_greedy` on programs of any length.

mod generated;

use generated::{fanout, merkle, mix, verifier};
use gsr::{schedule, schedule_greedy, Cost, Program};

/// Each shape at about 1,000 operations: the greedy schedule passes the check and is no longer than the plain one,
/// and for varops costs no more than it does for bytes.
#[test]
fn schedules_generated_programs() {
    for text in [merkle(250), mix(333), fanout(400), verifier(1000)] {
        let program = Program::parse(&text).unwrap();
        assert!(program.operations() > 900 && !program.searchable(), "{}", program.operations());
        let bytes = schedule_greedy(&program, Cost::Bytes).unwrap();
        let varops = schedule_greedy(&program, Cost::Varops).unwrap();
        for found in [&bytes, &varops] {
            program.verify(&found.script).unwrap();
            assert!(found.tried.is_empty());
        }
        assert!(bytes.script.len() <= bytes.plain_bytes && bytes.script.len() <= varops.script.len());
        assert!(varops.varops <= bytes.varops);
    }
}

/// The greedy schedule is shorter than the plain one on the shapes where the order of the operations matters.
#[test]
fn beats_the_plain_schedule() {
    for (text, most) in [(merkle(250), 0.95), (fanout(400), 0.95), (verifier(3000), 0.97)] {
        let found = schedule_greedy(&Program::parse(&text).unwrap(), Cost::Bytes).unwrap();
        assert!(
            (found.script.len() as f64) < most * found.plain_bytes as f64,
            "{} {}",
            found.script.len(),
            found.plain_bytes
        );
    }
}

/// The search takes at most 128 operations; the greedy scheduler takes more.
#[test]
fn schedules_above_the_limits_of_the_search() {
    let mut text = String::from("in prefix n0\nout prefix n65\n");
    for i in 0..65 {
        text += &format!("a{i} = prefix n{i} : CAT\nn{} = a{i} : SHA256\n", i + 1);
    }
    let program = Program::parse(&text).unwrap();
    assert_eq!(program.operations(), 130);
    assert!(schedule(&program, &[50]).unwrap_err().contains("130 operations and 132 values"));
    let found = schedule_greedy(&program, Cost::Bytes).unwrap();
    program.verify(&found.script).unwrap();
    assert!(found.script.len() < found.plain_bytes, "{} {}", found.script.len(), found.plain_bytes);
}

/// A program of more than 20,000 operations is scheduled and checked in well under a second in release builds.
#[test]
fn schedules_twenty_thousand_operations() {
    let program = Program::parse(&verifier(21_000)).unwrap();
    assert!(program.operations() > 20_000, "{}", program.operations());
    for cost in [Cost::Bytes, Cost::Varops] {
        let found = schedule_greedy(&program, cost).unwrap();
        program.verify(&found.script).unwrap();
        assert!(found.script.len() <= found.plain_bytes || cost == Cost::Varops);
    }
}

/// Programs that cannot be scheduled are refused as by the search.
#[test]
fn refuses_branches_and_raw_instructions() {
    let raw = Program::parse("in a b flag\nout x\nh = a b : CAT\nraw x = h flag : IF SHA256 ELSE HASH160 ENDIF\n");
    let error = schedule_greedy(&raw.unwrap(), Cost::Bytes).unwrap_err();
    assert!(error.contains("raw instructions can be verified, but not scheduled"), "{error}");
    let branch = "in a b c\nout x\nif c\n  x = a b : CAT\nelse\n  x = b a : CAT\nend\nx = x else x\n";
    let error = schedule_greedy(&Program::parse(branch).unwrap(), Cost::Bytes).unwrap_err();
    assert!(error.contains("a program with branches can be verified"), "{error}");
}

/// On a small program the greedy scheduler is what the search finds, or near it.
#[test]
fn schedules_small_programs() {
    let level = "
in  node:32 sibling:32 pos:<256 | root:32
out parent pos2 | root
bit       = pos              : 2 MOD
pair      = node sibling bit : ROLL CAT
parent:32 = pair             : SHA256
pos2      = pos              : 1 RSHIFT
";
    let program = Program::parse(level).unwrap();
    let found = schedule_greedy(&program, Cost::Bytes).unwrap();
    assert_eq!(found.text(), "ROT ROT 2 PICK 2 MOD ROLL CAT SHA256 SWAP 1 RSHIFT");
    assert_eq!((found.script.len(), found.plain_bytes, schedule(&program, &[300]).unwrap().script.len()), (12, 18, 10));
}
