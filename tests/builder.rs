//! `gsr::ProgramBuilder`: programs recorded from Rust are the programs of their text.

mod generated;

use gsr::{schedule, schedule_for, Cost, Program, ProgramBuilder, Value};
use std::collections::HashMap;

/// One step of a hash chain, as in tests/schedule.rs.
const STEP: &str = "
in  prefix node j
out prefix next j2
a    = prefix j : CAT
b    = a node   : CAT
next = b        : SHA256 16 LEFT
j2   = j        : 1ADD
";

/// One level of a Merkle path, as in tests/schedule.rs.
const LEVEL: &str = "
in  node sibling pos | root
out parent pos2 | root
bit    = pos              : 1 AND
pair   = node sibling bit : ROLL CAT
parent = pair             : SHA256
pos2   = pos              : 1 RSHIFT
";

/// A program with sizes, a literal operand, an operation with two results, another name and a drop.
const SIZED: &str = "
in  data:..40 n:<256 key:32
out rest h k
data size = data : SIZE
rest = size n : SUB
t = data 0x0102 : CAT
h:32 = t key : CAT SHA256
k = key
drop data
";

/// The builder calls for a straight-line program in the text format: what a generator would make.
fn record(text: &str) -> ProgramBuilder {
    let mut b = Program::builder();
    let mut env: HashMap<String, Value> = HashMap::new();
    let sized = |word: &str| match word.split_once(':') {
        Some((name, size)) => (name.to_string(), Some(size.to_string())),
        None => (word.to_string(), None),
    };
    let mut out = None;
    for line in text.lines().map(|l| l.split('#').next().unwrap().trim()).filter(|l| !l.is_empty()) {
        if let Some(rest) = line.strip_prefix("in ") {
            let (stack, alt) = rest.split_once('|').unwrap_or((rest, ""));
            for (words, on_alt) in [(stack, false), (alt, true)] {
                for (name, size) in words.split_whitespace().map(sized) {
                    let v = match on_alt {
                        false => b.input(&name, size.as_deref()),
                        true => b.alt_input(&name, size.as_deref()),
                    };
                    env.insert(name, v.unwrap());
                }
            }
        } else if let Some(rest) = line.strip_prefix("out ") {
            out = Some(rest.to_string());
        } else if let Some(rest) = line.strip_prefix("drop ") {
            let values: Vec<Value> = rest.split_whitespace().map(|n| env[n]).collect();
            b.drop(&values).unwrap();
        } else {
            let (results, rest) = line.split_once('=').unwrap();
            let results: Vec<(String, Option<String>)> = results.split_whitespace().map(sized).collect();
            let Some((operands, instructions)) = rest.split_once(':') else {
                let value = env[rest.trim()];
                let (name, size) = &results[0];
                b.name(value, name).unwrap();
                if let Some(size) = size {
                    b.size(value, size).unwrap();
                }
                env.insert(name.clone(), value);
                continue;
            };
            let operand = |b: &mut ProgramBuilder, word: &str| match word.starts_with(|c: char| c.is_ascii_digit()) {
                true => b.literal(word).unwrap(),
                false => env[word],
            };
            let operands: Vec<Value> = operands.split_whitespace().map(|w| operand(&mut b, w)).collect();
            let sizes: Vec<Option<&str>> = results.iter().map(|r| r.1.as_deref()).collect();
            let made = b.apply_sized(instructions, &operands, &sizes).unwrap();
            for ((name, _), &v) in results.iter().zip(made.values()) {
                b.name(v, name).unwrap();
                env.insert(name.clone(), v);
            }
        }
    }
    let out = out.expect("an `out` line");
    let (stack, alt) = out.split_once('|').unwrap_or((&out, ""));
    b.output(&stack.split_whitespace().map(|n| env[n]).collect::<Vec<_>>());
    b.alt_output(&alt.split_whitespace().map(|n| env[n]).collect::<Vec<_>>());
    b
}

/// Two programs schedule alike and have the same sizes.
fn same(recorded: &Program, parsed: &Program, beams: &[usize]) {
    assert_eq!(recorded.sizes(), parsed.sizes());
    assert_eq!(recorded.given(), parsed.given());
    for cost in [Cost::Bytes, Cost::Varops] {
        let (a, b) = (schedule_for(recorded, beams, cost).unwrap(), schedule_for(parsed, beams, cost).unwrap());
        assert_eq!(a, b, "{cost:?}");
        recorded.verify(&a.script).unwrap();
    }
}

/// The Merkle level, the chain step and a program with sizes and literals, recorded, are their text: the same
/// scripts, sizes and sizes taken as given; and the text the builder writes reads back as the same program.
#[test]
fn records_the_programs_of_the_text() {
    for text in [LEVEL, STEP, SIZED] {
        let builder = record(text);
        let written = builder.to_text();
        let recorded = builder.finish().unwrap_or_else(|e| panic!("{e}\n{text}"));
        let parsed = Program::parse(text).unwrap();
        same(&recorded, &parsed, &[50]);
        same(&Program::parse(&written).unwrap_or_else(|e| panic!("{e}\n{written}")), &parsed, &[50]);
    }
}

/// Without names, values are named by the builder, and the text it writes has those names.
#[test]
fn names_what_is_not_named() {
    let mut b = Program::builder();
    let x = b.input("x", Some("32")).unwrap();
    let k = b.literal("0x0102").unwrap();
    let [x2, size] = b.apply("SIZE", &[x]).unwrap().take().unwrap();
    assert_eq!(x2, x);
    let h = b.apply_code(&[0x7e, 0xa8], &[x, k]).unwrap().one().unwrap();
    assert_eq!(b.apply("CAT SHA256", &[x, k]).unwrap().one().unwrap(), h);
    b.output(&[h, size]);
    let text = b.to_text();
    assert_eq!(
        text,
        "in x:32\nout _v2 _v1\n_x0102 = : 0x0102\nx _v1 = x : SIZE\n_v2 = x _x0102 : CAT SHA256\n\
                      _v2 = x _x0102 : CAT SHA256\n"
    );
    let program = b.finish().unwrap();
    same(&program, &Program::parse(&text).unwrap(), &[50]);
}

/// A generated program of about 10,000 operations, recorded, schedules to the script of its text.
#[test]
fn records_a_long_program() {
    let text = generated::verifier(10_000);
    let start = std::time::Instant::now();
    let recorded = record(&text).finish().unwrap();
    let built = start.elapsed();
    let found = schedule(&recorded, &[]).unwrap();
    let through_builder = start.elapsed();
    let start = std::time::Instant::now();
    let parsed = Program::parse(&text).unwrap();
    let read = start.elapsed();
    let expected = schedule(&parsed, &[]).unwrap();
    let through_text = start.elapsed();
    assert!(recorded.operations() > 10_000, "{}", recorded.operations());
    recorded.verify(&found.script).unwrap();
    assert_eq!(found, expected);
    assert_eq!(recorded.sizes(), parsed.sizes());
    eprintln!(
        "recorded in {built:?}, scheduled by {through_builder:?}; read in {read:?}, scheduled by {through_text:?}"
    );
}

fn error(steps: impl FnOnce(&mut ProgramBuilder) -> Result<(), String>) -> String {
    let mut b = Program::builder();
    match steps(&mut b) {
        Err(e) => e,
        Ok(()) => b.finish().err().expect("an error"),
    }
}

/// What the parser refuses, the builder refuses with the call it comes from.
#[test]
fn says_which_call_is_wrong() {
    let e = error(|b| {
        let a = b.input("a", None)?;
        b.apply("SHA256 HASH257", &[a]).map(|_| ())
    });
    assert!(e.starts_with("operation 1 (SHA256 HASH257): HASH257: not an opcode"), "{e}");
    let e = error(|b| {
        let a = b.input("a", None)?;
        let h = b.apply("SHA256", &[a])?.one()?;
        b.apply("CAT", &[h]).map(|_| ())
    });
    assert!(e.starts_with("operation 2 (CAT): "), "{e}");
    let e = error(|b| {
        let a = b.input("a", None)?;
        b.apply("SHA256", &[a])?;
        b.output(&[a]);
        Ok(())
    });
    assert_eq!(e, "operation 1 (SHA256): _v1 is never used; list it in `out`, or say `drop _v1` if that is meant");
    let e = error(|b| {
        let a = b.input("a", Some("..40"))?;
        let h = b.apply("SHA256", &[a])?.one()?;
        b.size(h, "20")?;
        b.output(&[h]);
        Ok(())
    });
    assert_eq!(e, "the size of _v1: _v1 is 32 bytes, not 20 bytes as declared");
    let e = error(|b| {
        let a = b.input("a", None)?;
        let [_, _] = b.apply("SIZE", &[a])?.take()?;
        b.apply("SIZE", &[a])?.one().map(|_| ())
    });
    assert_eq!(e, "operation 2 (SIZE): the instructions leave 2 items, not 1");
    let mut other = Program::builder();
    let foreign = other.input("a", None).unwrap();
    let e = error(|b| {
        let a = b.input("a", None)?;
        b.apply("CAT", &[a, foreign]).map(|_| ())
    });
    assert_eq!(e, "a value of another builder");
    let e = error(|b| {
        let a = b.input("a", None)?;
        b.apply("SHA256", &[a])?;
        b.input("c", None).map(|_| ())
    });
    assert_eq!(e, "the input c: inputs come before the operations");
    assert!(error(|b| b.input("_a", None).map(|_| ())).contains("beginning with `_`"));
    // after an error, every call returns it
    let mut b = Program::builder();
    let a = b.input("a", None).unwrap();
    let first = b.apply("NOPE", &[a]).unwrap_err();
    assert_eq!(b.apply("SHA256", &[a]).unwrap_err(), first);
    assert_eq!(b.finish().err(), Some(first));
}
