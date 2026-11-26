//! Hints: inputs whose place on the altstack the scheduler chooses.

mod generated;

use generated::remainders;
use gsr::{schedule, schedule_for, schedule_greedy, Cost, Program};

/// A quotient and a remainder checked against a product, and both read again for the output.
const CHECK: &str = "
in  a:8 b:8
out c
hint q:8 r:<256
p = a b : MUL
t = q b : MUL
u = t r : ADD
  = u p : EQUALVERIFY
c = q r : CAT
";

fn names(found: &gsr::Scheduled) -> Vec<&str> {
    found.hints.iter().map(String::as_str).collect()
}

/// The hints are placed in the order the schedule first reads them, and the script computes the program with
/// them in that order, not in another.
#[test]
fn places_the_hints_in_the_order_read() {
    let program = Program::parse(CHECK).unwrap();
    assert_eq!(program.hints(), ["q", "r"]);
    for cost in [Cost::Bytes, Cost::Varops] {
        let found = schedule_for(&program, &[300], cost).unwrap();
        assert_eq!(names(&found), ["q", "r"]);
        program.with_hints(&names(&found)).unwrap().verify(&found.script).unwrap();
        let error = program.with_hints(&["r", "q"]).unwrap().verify(&found.script).unwrap_err();
        assert!(error.contains("leaves the stack"), "{error}");
        assert_eq!(found.hint_prologue(), [0x6b, 0x6b]);
    }
    // the rounds read their quotient, then their remainder
    let wanted: Vec<String> = (0..40).flat_map(|i| [format!("q{i}"), format!("m{i}")]).collect();
    for rounds in [5, 40] {
        let program = Program::parse(&remainders(rounds, false)).unwrap();
        let found = schedule(&program, &[300]).unwrap();
        assert_eq!(found.hints, wanted[..2 * rounds], "{rounds}");
        let greedy = schedule_greedy(&program, Cost::Bytes).unwrap();
        program.with_hints(&names(&greedy)).unwrap().verify(&greedy.script).unwrap();
    }
}

/// Without a placement there is nothing to verify against.
#[test]
fn verifies_only_placed_hints() {
    let program = Program::parse(CHECK).unwrap();
    let found = schedule(&program, &[50]).unwrap();
    let error = program.verify(&found.script).unwrap_err();
    assert!(error.contains("place them first"), "{error}");
    assert!(program.trace(&found.script).unwrap_err().contains("place them first"));
    assert!(program.with_hints(&["q"]).err().unwrap().contains("the hint r is not placed"));
    assert!(program.with_hints(&["q", "q", "r"]).err().unwrap().contains("placed twice"));
    assert!(program.with_hints(&["q", "a"]).err().unwrap().contains("a is not a hint"));
    // a placed program schedules as an ordinary one, with the hints where they were placed
    let placed = program.with_hints(&["r", "q"]).unwrap();
    let again = schedule(&placed, &[50]).unwrap();
    assert_eq!(names(&again), ["r", "q"]);
    placed.verify(&again.script).unwrap();
}

/// A hint read twice comes off the altstack once and is copied.
#[test]
fn takes_a_hint_once() {
    let program = Program::parse("in a\nout b\nhint h:32\nx = h : SHA256\nb = x h a : CAT CAT\n").unwrap();
    for found in [schedule(&program, &[50]).unwrap(), schedule_greedy(&program, Cost::Bytes).unwrap()] {
        assert_eq!(found.script.iter().filter(|&&b| b == 0x6c).count(), 1, "{}", found.text());
        program.with_hints(&names(&found)).unwrap().verify(&found.script).unwrap();
    }
}

#[test]
fn refuses_wrong_hints() {
    let err = |text: &str| Program::parse(text).err().unwrap_or_else(|| panic!("no error for {text}"));
    assert_eq!(err("in a\nout b\nhint h\nb = a : SHA256\n"), "line 3: the hint h is never read by an operation");
    assert!(err("in a\nout b\nhint h\nhint h\nb = h a : CAT\n").contains("line 4: h already names a value"));
    assert!(err("in a\nout b\nhint a\nb = a : SHA256\n").contains("line 3: a already names a value"));
    assert!(err("hint a\nin a\nout b\nb = a : SHA256\n").contains("line 2: a is a hint, not an input"));
    assert!(err("in a\nout b\nhint h | g\nb = h a : CAT\n").contains("expected `hint"));
}

/// The text the builder writes has the hints, and the builder and the text give the same program.
#[test]
fn records_hints() {
    let mut b = Program::builder();
    let a = b.input("a", Some("8")).unwrap();
    let x = b.apply("SHA256", &[a]).unwrap().one().unwrap();
    let h = b.hint("h", Some("32")).unwrap();
    let c = b.apply("CAT", &[x, h]).unwrap().one().unwrap();
    b.output(&[c]);
    assert!(b.hint("h", None).unwrap_err().contains("h already names a value"));
    let mut b = Program::builder();
    let a = b.input("a", Some("8")).unwrap();
    let x = b.apply("SHA256", &[a]).unwrap().one().unwrap();
    let h = b.hint("h", Some("32")).unwrap();
    let g = b.hint("g", None).unwrap();
    let c = b.apply("CAT CAT", &[g, x, h]).unwrap().one().unwrap();
    b.output(&[c]);
    let text = b.to_text();
    assert_eq!(text, "in a:8\nout _v2\n_v1 = a : SHA256\nhint h:32\nhint g\n_v2 = g _v1 h : CAT CAT\n");
    let (recorded, parsed) = (b.finish().unwrap(), Program::parse(&text).unwrap());
    assert_eq!(recorded.hints(), parsed.hints());
    assert_eq!(recorded.sizes(), parsed.sizes());
    for cost in [Cost::Bytes, Cost::Varops] {
        assert_eq!(schedule_for(&recorded, &[50], cost).unwrap(), schedule_for(&parsed, &[50], cost).unwrap());
    }
}

/// Above the limits of the search, the hints are placed by the greedy and the script improved window by window;
/// it is shorter than with the same values as inputs at the bottom of the stack.
#[test]
fn places_hints_in_long_programs() {
    let program = Program::parse(&remainders(200, false)).unwrap();
    assert!(program.operations() == 1000 && program.with_hints(&[]).is_err());
    let found = schedule(&program, &[]).unwrap();
    assert_eq!(found.hints.len(), 400);
    program.with_hints(&names(&found)).unwrap().verify(&found.script).unwrap();
    let inputs = schedule(&Program::parse(&remainders(200, true)).unwrap(), &[]).unwrap();
    assert!(found.script.len() < inputs.script.len(), "{} {}", found.script.len(), inputs.script.len());
}
