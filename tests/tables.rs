//! Tables: values kept in place on the stack and read with a computed index.

use gsr::{assemble, build, schedule, schedule_for, schedule_greedy, Cost, Options, Program, Scheduled};

/// Four entries below an index and another value; the read is concatenated with that value.
const READ: &str = "
in  t3 t2 t1 t0 i x
out y
table T = t0 t1 t2 t3
e = T i : 3 AND PICK
y = e x : CAT
";

fn err(text: &str) -> String {
    Program::parse(text).err().unwrap_or_else(|| panic!("no error for {text}"))
}

fn schedules(program: &Program) -> Vec<Scheduled> {
    let mut found = Vec::new();
    for cost in [Cost::Bytes, Cost::Varops] {
        found.push(schedule_for(program, &[50], cost).unwrap());
        found.push(schedule_greedy(program, cost).unwrap());
    }
    found
}

/// The bits of a number, a window at a time, read from a table into a hash chain: as the measurements of
/// `docs/stack-scheduling.md` have it.
fn bits(rounds: usize, entries: usize) -> String {
    let layout: Vec<String> = (0..entries).rev().map(|j| format!("t{j}")).collect();
    let mut text = format!("in {} s0:32 acc0:32\nout acc{rounds}\n", layout.join(" "));
    text += &format!("table T = {}\n", (0..entries).map(|j| format!("t{j}")).collect::<Vec<_>>().join(" "));
    let shift = entries.trailing_zeros();
    for r in 0..rounds {
        text += &format!("d{r} = s{r} : {} AND\ne{r} = T d{r} : PICK\n", entries - 1);
        text += &format!("acc{} = acc{r} e{r} : CAT SHA256\ns{} = s{r} : {shift} RSHIFT\n", r + 1, r + 1);
    }
    text + &format!("drop s{rounds}\n")
}

/// A read is `<k> ADD PICK` with `k` the items between its index and the table, written from the stacks where it
/// runs, and the scripts pass the check.
#[test]
fn reads_with_the_offset_where_they_run() {
    let program = Program::parse(READ).unwrap();
    assert!(!program.searchable(), "a program with a table is not searched whole");
    for found in schedules(&program) {
        program.verify(&found.script).unwrap_or_else(|e| panic!("{}: {e}", found.text()));
    }
    let found = schedule(&program, &[50]).unwrap();
    assert!(found.text().contains("3 AND 1 ADD PICK"), "{}", found.text());
}

/// The check takes a read for the entry at its index among the items it can reach: a script that reaches from
/// another depth, or further, reads another entry or another item, and fails.
#[test]
fn a_wrong_offset_fails_the_check() {
    let program = Program::parse(READ).unwrap();
    let script = |read: &str| assemble(&format!("SWAP {read} SWAP CAT NIP NIP NIP NIP")).unwrap();
    program.verify(&script("3 AND 1 ADD PICK")).unwrap();
    program.verify(&script("3 AND 1 SWAP ADD PICK")).unwrap();
    for wrong in ["3 AND PICK", "3 AND 2 ADD PICK", "3 AND 1ADD PICK", "1 ADD 3 AND PICK", "7 AND 1 ADD PICK"] {
        let error = program.verify(&script(wrong)).err().unwrap_or_else(|| panic!("{wrong} passes"));
        assert!(error.contains("PICK"), "{wrong}: {error}");
    }
    // the same entries in another order are another table
    let swapped = assemble("SWAP 3 AND 1 ADD PICK SWAP CAT NIP NIP NIP NIP").unwrap();
    let other = Program::parse(&READ.replace("t0 t1 t2 t3", "t1 t0 t2 t3")).unwrap();
    assert!(other.verify(&swapped).is_err());
}

/// An index the script does not bound below the table's length is refused, with how to bound it.
#[test]
fn refuses_unbounded_indices() {
    let unbounded = READ.replace("3 AND PICK", "PICK");
    assert_eq!(
        err(&unbounded),
        "line 5: the index of a read of T has no bound that the script establishes: end the index with `3 AND` or \
         `3 MIN`, or `4 MOD`"
    );
    assert_eq!(
        err(&READ.replace("3 AND PICK", "7 AND PICK")),
        "line 5: the index of a read of T may be 7, past its 4 entries: end the index with `3 AND` or `3 MIN`, or \
         `4 MOD`"
    );
    // a declared size is taken as given, so it bounds nothing
    assert!(err(&unbounded.replace(" i x", " i:<4 x")).contains("has no bound"));
    assert!(err(&READ.replace("3 AND PICK", "3 AND")).contains("ends with PICK"));
    assert!(err(&READ.replace("e = T i", "e = i T")).contains("T is a table"));
    assert!(err(&READ.replace("T i : 3 AND PICK", "T : 3 PICK")).contains("constant index"));
    assert!(err(&READ.replace("table T = t0 t1 t2 t3", "table T = t0 t1 t2 t3 q")).contains("q is not defined"));
    assert!(err(&READ.replace("table T = t0 t1 t2 t3", "table x = t0 t1 t2 t3")).contains("already names"));
}

/// Entries that lie next to each other in the order of the table are pinned where they are, with no moves: a
/// read then costs its instructions and its `PICK`.
#[test]
fn pins_entries_in_place() {
    let program = Program::parse("in a b c d i\nout x\ntable T = d c b a\nx = T i : 3 AND PICK\ndrop a b c d\n");
    let program = program.unwrap();
    for found in schedules(&program) {
        assert!(found.text().starts_with("3 AND PICK"), "{}", found.text());
    }
    // below other items too
    let program = Program::parse(&bits(3, 16)).unwrap();
    let found = schedule(&program, &[50]).unwrap();
    assert!(found.text().starts_with("OVER 15 AND 2 ADD PICK CAT SHA256"), "{}", found.text());
    program.verify(&found.script).unwrap();
}

/// After its last read a table's entries are ordinary values: outputs where the outputs want them.
#[test]
fn entries_are_outputs_after_the_last_read() {
    let program = Program::parse("in a b c d i\nout a b c d x\ntable T = d c b a\nx = T i : 3 AND PICK\n").unwrap();
    for found in schedules(&program) {
        assert_eq!(found.text(), "3 AND PICK");
    }
    // an entry read elsewhere too, before and after the reads
    let text = "in a b c d i\nout y z a\nu = a b : CAT\ntable T = a b c d\nx = T i : 3 AND PICK\ny = x u : CAT\n\
                z = c d : CAT\n";
    let program = Program::parse(text).unwrap();
    for found in schedules(&program) {
        program.verify(&found.script).unwrap_or_else(|e| panic!("{}: {e}", found.text()));
    }
}

/// A table of hints: they come off the altstack where the table wants them.
#[test]
fn tables_of_hints() {
    let text = "in i j\nhint a:32\nhint b:32\nhint c:32\nhint d:32\nout x y\ntable T = a b c d\n\
                x = T i : 3 AND PICK\ny = T j i : ADD 3 AND PICK\n";
    let program = Program::parse(text).unwrap();
    for found in schedules(&program) {
        assert_eq!(found.hints, ["d", "c", "b", "a"], "{}", found.text());
        let names: Vec<&str> = found.hints.iter().map(String::as_str).collect();
        program.with_hints(&names).unwrap().verify(&found.script).unwrap();
    }
}

/// Two tables, one of computed values and one with an entry read from the other.
#[test]
fn several_tables() {
    let text = "in a b i\nout z\nu = a : SHA256\nv = b : SHA256\ntable T = u v a b\nx = T i : 3 AND PICK\n\
                w = a b : CAT\ntable S = w x\ny = S i : 1 AND PICK\nz = x y u : CAT CAT\n";
    let program = Program::parse(text).unwrap();
    for found in schedules(&program) {
        program.verify(&found.script).unwrap_or_else(|e| panic!("{}: {e}", found.text()));
    }
}

/// Long programs go through the greedy scheduler and the windows; with 256 entries too.
#[test]
fn long_programs_with_tables() {
    for (rounds, entries) in [(100, 16), (200, 16), (30, 256), (60, 256)] {
        let program = Program::parse(&bits(rounds, entries)).unwrap();
        for cost in [Cost::Bytes, Cost::Varops] {
            let (greedy, windows) =
                (schedule_greedy(&program, cost).unwrap(), schedule_for(&program, &[], cost).unwrap());
            program.verify(&windows.script).unwrap();
            let measure = |s: &Scheduled| match cost {
                Cost::Bytes => (s.script.len() as u64, s.varops),
                Cost::Varops => (s.varops, s.script.len() as u64),
            };
            assert!(measure(&windows) <= measure(&greedy), "{rounds} {entries} {cost:?}");
        }
    }
    // a round is eleven or twelve bytes (`15 AND` or `255 AND`): the table is never moved
    let bytes =
        |rounds: usize, entries: usize| schedule(&Program::parse(&bits(rounds, entries)).unwrap(), &[]).unwrap();
    for (entries, most) in [(16, 11), (256, 12)] {
        let rounds = bytes(200, entries).script.len() - bytes(100, entries).script.len();
        assert!(rounds <= 100 * most + 4, "{entries}: {rounds}");
    }
}

/// A recorded program with a table is the program of its text, and the text reads back as the same.
#[test]
fn builder_and_text_agree() {
    let mut b = Program::builder();
    let t: Vec<_> = ["t3", "t2", "t1", "t0"].iter().map(|n| b.input(n, None).unwrap()).collect();
    let (i, x) = (b.input("i", None).unwrap(), b.input("x", None).unwrap());
    let table = b.table("T", &[t[3], t[2], t[1], t[0]]).unwrap();
    let e = b.lookup(table, "3 AND", &[i]).unwrap();
    assert_eq!(b.lookup(table, "3 AND", &[i]).unwrap(), e, "the same read is the same value");
    let bounded = b.apply("3 AND", &[x]).unwrap().one().unwrap();
    let f = b.read(table, bounded).unwrap();
    let y = b.apply("CAT", &[e, f]).unwrap().one().unwrap();
    b.output(&[y]);
    let text = b.to_text();
    assert!(text.contains("table T = t0 t1 t2 t3\n_v1 = T i : 3 AND PICK\n"), "{text}");
    assert!(text.contains("_v3 = T _v2 : PICK\n"), "{text}");
    let recorded = b.finish().unwrap();
    let parsed = Program::parse(&text).unwrap();
    let found = schedule(&recorded, &[50]).unwrap();
    assert_eq!(found, schedule(&parsed, &[50]).unwrap());
    parsed.verify(&found.script).unwrap();
    // an unbounded index is refused by the builder as by the text
    let mut b = Program::builder();
    let (t1, t0) = (b.input("t1", None).unwrap(), b.input("t0", None).unwrap());
    let i = b.input("i", None).unwrap();
    let table = b.table("T", &[t0, t1]).unwrap();
    let error = b.read(table, i).unwrap_err();
    assert!(error.starts_with("operation 2 (T PICK): the index of a read of T has no bound"), "{error}");
}

/// `table` is a keyword only as `table name = values`: a value may still be called so.
#[test]
fn table_is_a_keyword_only_where_it_declares_one() {
    let program = Program::parse("in a\nout table x\ntable x = a : SIZE\n").unwrap();
    assert_eq!(schedule(&program, &[50]).unwrap().text(), "SIZE");
    let program = Program::parse("in a\nout table\ntable = a : SHA256\n").unwrap();
    assert_eq!(schedule(&program, &[50]).unwrap().text(), "SHA256");
}

/// `gsr build` does not take tables yet, and says so.
#[test]
fn build_refuses_tables() {
    let source = "in a b i\nout x\ntable T = a b\nx = T i : 1 AND PICK\n";
    let options = Options {
        params: Vec::new(),
        beams: vec![20],
        piece: true,
        spend: None,
        cost: Default::default(),
        subs: Default::default(),
    };
    let error = build(source, &options).err().unwrap();
    assert!(error.contains("`gsr build` does not take tables yet"), "{error}");
}
