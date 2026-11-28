//! `gsr::build` on small leaves.

use gsr::{build, disasm, expand_source, info, Block, Cost, Options, Program, Spend, Subs};

/// A Merkle path of eight levels to a root that the leaf commits to.
const MERKLE: &str = "
param ROOT
const LEVELS = 8

fn parent(node, sibling, pos) -> node, pos:
    bit  = pos : 1 AND
    node = node sibling bit : ROLL CAT SHA256
    pos  = pos : 1 RSHIFT

in  path[LEVELS] leaf pos
out ok
node = leaf : SHA256
for sibling in path:
    node, pos = parent(node, sibling, pos)
drop pos
ok = node ROOT : EQUAL
";

/// A hash chain of fifteen steps.
const CHAIN: &str = "
param PREFIX = 0x000102030405060708090a0b0c0d0e0f
fn step(node, j) -> next, j2:
    a    = PREFIX j : CAT
    b    = a node   : CAT
    next = b        : SHA256 16 LEFT
    j2   = j        : 1ADD
in node j
out node
repeat 15:
    node, j = step(node, j)
drop j
";

fn options(params: &[(&str, &str)], piece: bool) -> Options {
    let params = params.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect();
    Options { params, beams: vec![100], piece, spend: None, cost: Default::default(), subs: Default::default() }
}

fn error(source: &str) -> String {
    build(source, &options(&[], false)).err().unwrap_or_else(|| panic!("no error for:\n{source}"))
}

/// The instructions of a script without macros, on one line.
fn text(script: &[u8]) -> String {
    let listing = disasm(script, false).unwrap();
    let words = listing.lines().skip(1).filter_map(|l| l.split_whitespace().nth(1));
    words.filter(|w| !w.starts_with('@')).collect::<Vec<_>>().join(" ")
}

#[test]
fn builds_a_merkle_path() {
    let root = format!("0x{}", "ab".repeat(32));
    let built = build(MERKLE, &options(&[("ROOT", &root)], false)).unwrap();
    assert_eq!((built.script.len(), built.plain.len(), built.operations), (63, 117, 27));
    let blocks = [(0, 1, 2), (13, 8, 10), (0, 1, 35)].map(|(line, rounds, bytes)| Block { line, rounds, bytes });
    assert_eq!(built.blocks, blocks);
    let round = "OVER 1 RSHIFT SWAP 2SWAP 1 AND ROLL CAT SHA256 ";
    assert_eq!(text(&built.plain), format!("SWAP SHA256 {}<32B> EQUAL NIP", round.repeat(8)));
    // the first witness item is the last sibling
    assert_eq!(built.witness.join(" "), "path[7] path[6] path[5] path[4] path[3] path[2] path[1] path[0] leaf pos");
    assert_eq!((built.report.witness_items.clone(), built.report.diagnostics.len()), (Some(vec![10]), 0));
    // the script is the macro-compressed one, and both compute the expanded program
    assert_eq!(built.script[0], 0xd0);
    assert_eq!(gsr::unroll(&built.script).unwrap(), built.plain);
    let program = Program::parse(&built.program).unwrap();
    assert!(built.program.contains("node'3 = node'2 path'2 bit'2 : ROLL CAT SHA256\n"), "{}", built.program);
    program.verify(&built.script).unwrap();
    // without the last round it does not
    let short = built.plain.len() - 35 - 10;
    let cut = [&built.plain[..short], &built.plain[short + 10..]].concat();
    assert!(program.verify(&cut).unwrap_err().contains("leaves the stack"));
}

#[test]
fn builds_a_hash_chain() {
    let built = build(CHAIN, &options(&[], false)).unwrap();
    assert_eq!((built.script.len(), built.plain.len(), built.operations), (47, 391, 61));
    let round = "<16B> OVER CAT ROT CAT SHA256 16 LEFT SWAP 1ADD ";
    assert_eq!(text(&built.plain), format!("{}DROP", round.repeat(15)));
    // a parameter given to the build replaces its default
    let other = build(CHAIN, &options(&[("PREFIX", "7")], false)).unwrap();
    assert_eq!(text(&other.plain), format!("{}DROP", "7 OVER CAT ROT CAT SHA256 16 LEFT SWAP 1ADD ".repeat(15)));
}

#[test]
fn keeps_values_across_loops() {
    // `total` lives past the first loop, `salt` is read in both, and the second loop is inside a function
    let source = "
fn mix(a, b) -> c:
    c = a b : CAT SHA256
fn stretch(x, salt) -> x:
    repeat 3:
        x = mix(salt, x)
in  items[4] salt total limit
out ok
acc = salt
for item in items:
    acc = mix(acc, mix(item, 7))
acc = stretch(acc, salt)
sum = total acc : SIZE NIP ADD
ok  = sum limit : LESSTHAN
";
    let built = build(source, &options(&[], false)).unwrap();
    assert_eq!(
        built.blocks.iter().map(|b| (b.line, b.rounds)).collect::<Vec<_>>(),
        [(0, 1), (10, 4), (0, 1), (5, 3), (0, 1)]
    );
    assert_eq!(built.operations, 14);
    Program::parse(&built.program).unwrap().verify(&built.script).unwrap();
    // `acc` starts as `salt`, which is read again later: the loop works on a copy, and reaches past what it
    // does not read
    assert!(built.program.contains("acc = salt\nc = items _7 : CAT SHA256\nc'2 = acc c : CAT SHA256\n"));
    let round = "4 ROLL 7 CAT SHA256 CAT SHA256 ";
    assert!(text(&built.plain).starts_with(&format!("2 PICK {}TOALTSTACK", round.repeat(4))), "{}", text(&built.plain));
    // items taken two at a time, the first of each two from the top
    let source = "
in  pairs[6] acc
out acc
for left, right in pairs:
    acc = acc left right : CAT CAT SHA256
";
    let built = build(source, &options(&[], false)).unwrap();
    assert_eq!(text(&built.plain), "SWAP ROT CAT CAT SHA256 ".repeat(3).trim_end());
    assert!(built.program.contains("acc'2 = acc pairs pairs'2 : CAT CAT SHA256\n"), "{}", built.program);
    assert_eq!(built.witness.join(" "), "pairs[5] pairs[4] pairs[3] pairs[2] pairs[1] pairs[0] acc");
}

#[test]
fn builds_a_part_of_a_leaf() {
    let source = "
in  a b | c
out sum | c
sum = a b : ADD
= c sum : EQUALVERIFY
";
    assert!(error(source).contains("line 3: a leaf starts with an empty altstack"), "{}", error(source));
    let built = build(source, &options(&[], true)).unwrap();
    assert_eq!(text(&built.plain), "ADD FROMALTSTACK 2DUP EQUALVERIFY TOALTSTACK");
    // a leaf that leaves nothing fails the check
    let source = "in a b\nout ok\n= a b : EQUALVERIFY\nok = : 0 0 EQUALVERIFY 1";
    assert_eq!(text(&build(source, &options(&[], false)).unwrap().plain), "EQUALVERIFY 0 0 EQUALVERIFY 1");
    let source = "in a\nout ok\nok = a : 0xff".replace("0xff", "RESERVED");
    assert!(error(&source).contains("RESERVED"), "{}", error(&source));
}

#[test]
fn says_where_the_source_is_wrong() {
    let leaf = |body: &str| format!("fn twice(a) -> b:\n    b = a : DUP CAT\nin x\nout y\n{body}");
    let err = |body: &str| error(&leaf(body));
    assert_eq!(err("y = z : SHA256"), "line 5: z is not defined");
    assert_eq!(err("y = thrice(x)"), "line 5: thrice is not a function");
    assert_eq!(err("y = twice(x, x)"), "line 5: twice takes 1 values, not 2");
    assert_eq!(err("y, z = twice(x)"), "line 5: twice gives 1 values, but 2 are named");
    assert_eq!(err("y = x : SHA256\nrepeat 2:\ny = y : SHA256"), "line 6: an indented block must follow");
    assert_eq!(err("y = x : SHA256\n  y = y : SHA256"), "line 6: unexpected indentation");
    assert_eq!(err("y = x : SHA256\nrepeat 0:\n    y = y : SHA256"), "line 6: a loop has 1 to 4096 rounds, not 0");
    assert_eq!(err("y = x : SHA256\nif x:\n    drop y"), "line 6: y is dropped in the branch, but defined before it");
    assert_eq!(
        err("y = x : SHA256\nif 1:\n    y = y : SHA256"),
        "line 6: the condition is a constant: the branch is decided"
    );
    assert_eq!(
        err("y = x : SHA256\nelse:\n    y = y : SHA256"),
        "line 6: `else:` follows the block of an `if`, at its indentation"
    );
    assert_eq!(err("if x:\n    y = x : SHA256"), "line 4: y is not defined");
    assert_eq!(
        err("y = x : SHA256\nif x:\n    t = y : SHA256"),
        "line 7: t is never used; list it in `out`, or say `drop t` if that is meant"
    );
    assert_eq!(err("for a in x:\n    y = a : SHA256"), "line 5: x is not an array of `in`");
    assert_eq!(err("y = x : SHA256\nconst DUP = 1"), "line 6: DUP is the name of an opcode");
    assert_eq!(err("y = x : SHA256\nparam K"), "line 6: param K has no value: give one with --param K=…");
    // what the expanded program is refused for, at the line of the source
    assert_eq!(
        err("y = x : SHA256\nz = x : SHA1"),
        "line 6: z is never used; list it in `out`, or say `drop z` if that is meant"
    );
    assert_eq!(
        err("y = x : CAT"),
        "line 5: byte 0: OP_CAT reaches below the stack (an operation reaches only its operands)"
    );
    assert_eq!(
        err("y = twice(x)\nz = twice(y)"),
        "line 2 (called from line 6): b'2 is never used; list it in `out`, or say `drop b'2` if that is meant"
    );
    // a value of the last round that nothing reads
    let counted = "in x n\nout x\nrepeat 3:\n    x = x : SHA256\n    n = n : 1ADD";
    assert_eq!(error(counted), "line 5: n'4 is never used; list it in `out`, or say `drop n'4` if that is meant");
    let built = build(&format!("{counted}\ndrop n"), &options(&[], false)).unwrap();
    assert_eq!(text(&built.plain), format!("{}DROP", "1ADD TOALTSTACK SHA256 FROMALTSTACK ".repeat(3)));
    // an item of `in` that nothing reads
    assert_eq!(error("in a b\nout ok\nok = a : SHA256"), "line 1: b is never used; say `drop b` if that is meant");
    assert_eq!(
        text(&build("in a b\nout ok\ndrop b\nok = a : SHA256", &options(&[], false)).unwrap().plain),
        "DROP SHA256"
    );
    assert_eq!(error("in a[2] b\nout ok\nok = b : SHA256"), "line 1: no loop takes the items of a");
    // text as a constant and among the instructions
    let tagged = "const TAG = \"leaf\"\nin x\nout y\ny = TAG x : CAT \"node\" CAT SHA256";
    assert_eq!(text(&build(tagged, &options(&[], false)).unwrap().plain), "1717658988 SWAP CAT 1701080942 CAT SHA256");
    // parameters
    let with = |params: &[(&str, &str)]| build("param K\nin x\nout y\ny = x K : ADD", &options(params, false));
    assert_eq!(text(&with(&[("K", "5")]).unwrap().plain), "5 ADD");
    assert_eq!(with(&[("J", "5")]).unwrap_err(), "J is not a `param` of the source");
    assert_eq!(with(&[("K", "five")]).unwrap_err(), "param K: five is not a number, 0x hex or \"text\"");
}

const SWAPPED: &str = "\
param ROOT
const LEVELS = 8
in  path[LEVELS] leaf pos
out ok
node = leaf : SHA256
for sibling in path:
    bit = pos : 2 MOD
    l, r = sibling, node
    if bit:
        l, r = r, l
    node = l r : CAT SHA256
    pos = pos : 1 RSHIFT
drop pos
ok = node ROOT : EQUAL
";

#[test]
fn builds_branches() {
    // a swap that depends on a bit of the witness
    let root = format!("0x{}", "ab".repeat(32));
    let built = build(SWAPPED, &options(&[("ROOT", &root)], false)).unwrap();
    assert_eq!((built.script.len(), built.plain.len()), (67, 142));
    let round = "DUP ROT 2SWAP 2 MOD NOTIF SWAP ENDIF CAT SHA256 SWAP 1 RSHIFT ";
    assert_eq!(text(&built.plain), format!("SWAP SHA256 SWAP {}DROP <32B> EQUAL", round.repeat(8)));
    let merged = "if bit'2\nelse\nend\nl'2 = node'2 else path'2\nr'2 = path'2 else node'2\n";
    assert!(built.program.contains(merged), "{}", built.program);
    let program = Program::parse(&built.program).unwrap();
    program.verify(&built.script).unwrap();
    // the other side of the branch is another script
    let at = built.plain.iter().position(|&b| b == 0x64).unwrap();
    let mut other = built.plain.clone();
    other[at] = 0x63;
    let wrong = program.verify(&other).unwrap_err();
    assert!(
        wrong.starts_with("the script leaves the stack [EQUAL(ROOT, SHA256(CAT((bit'8 ? ") && wrong.len() < 400,
        "{wrong}"
    );
    // rules on one side, a value named on both sides, a branch in a branch
    let source = "\
fn pick(a, b, which) -> r:
    r = a
    if which:
        r = b
in  a b c which deep
out ok
x = pick(a, b, which)
if deep:
    y = x c : CAT SHA256
    if which:
        y = y : HASH160
    else:
        = c 3 : EQUALVERIFY
else:
    y = c x : CAT SHA256
ok = y c : EQUAL
";
    let built = build(source, &options(&[], false)).unwrap();
    let script = "OVER 2ROT ROT IF NIP ELSE DROP ENDIF ROT SWAP 2SWAP IF TUCK CAT SHA256 ROT IF HASH160 ELSE OVER 3 \
                  EQUALVERIFY ENDIF ELSE DUP 2SWAP NIP CAT SHA256 ENDIF EQUAL";
    assert_eq!(text(&built.plain), script);
    let merged = "if which\nelse\nend\nr = b else a\n";
    assert!(built.program.contains(merged) && built.program.contains("\ny'5 = y'3 else y'4\n"), "{}", built.program);
    // a loop in a branch, a branch that changes what a loop keeps, a loop in a loop
    let source = "\
in  acc n flag
out acc
if flag:
    repeat 4:
        acc = acc : SHA256
repeat 3:
    odd = n : 2 MOD
    if odd:
        acc = acc n : CAT HASH160
    repeat 2:
        acc = acc : SHA256
    n = n : 1 RSHIFT
drop n
";
    let built = build(source, &options(&[], false)).unwrap();
    let round = "TUCK 2 MOD IF OVER CAT HASH160 ENDIF SHA256 SHA256 SWAP 1 RSHIFT ";
    assert_eq!(
        text(&built.plain),
        format!("ROT SWAP IF SHA256 SHA256 SHA256 SHA256 ENDIF SWAP {}DROP", round.repeat(3))
    );
    let blocks = [(0, 2), (3, 6), (0, 1), (6, 13), (0, 1)];
    assert_eq!(built.blocks.iter().map(|b| (b.line, b.bytes)).collect::<Vec<_>>(), blocks);
    assert_eq!((built.script.len(), built.plain.len()), (31, 49));
}

#[test]
fn builds_raw_instructions() {
    // instructions that the build does not look into: they stay as written, where they are written
    let source = "\
const K = 7
fn either(h, flag) -> x:
    raw x = h flag : IF SHA256 ELSE HASH160 K ADD ENDIF
in  a b n m
out ok
h = a b : CAT SHA256
x = either(h, n)
repeat 2:
    x = either(x, m)
raw = n : IFDUP NOTIF 1 VERIFY ENDIF
ok = x a : EQUAL
";
    let built = build(source, &options(&[], false)).unwrap();
    let either = "IF SHA256 ELSE HASH160 7 ADD ENDIF";
    let script = format!(
        "ROT 2OVER SWAP ROT CAT SHA256 SWAP {either} OVER {either} OVER {either} NIP SWAP IFDUP NOTIF 1 VERIFY ENDIF \
         EQUAL"
    );
    assert_eq!(text(&built.plain), script);
    assert!(built.program.contains("raw x'2 = x m : IF SHA256 ELSE HASH160 7 ADD ENDIF\n"), "{}", built.program);
    let program = Program::parse(&built.program).unwrap();
    program.verify(&built.script).unwrap();
    assert!(program.trace(&built.plain).unwrap().contains("\nIF SHA256 ELSE HASH160 7 ADD ENDIF  a n m x'2\n"));
    // other instructions in their place are not the program's
    let at = built.plain.iter().position(|&b| b == 0xa9).unwrap();
    let mut other = built.plain.clone();
    other[at] = 0xa8;
    assert!(program.verify(&other).is_err());
    assert_eq!(error("in a\nout b\nraw b = a"), "line 3: expected `raw results = operands : instructions`");
    assert_eq!(error("in a\nout b\nraw b = a : NOSUCH"), "line 3: NOSUCH: not an opcode, a number, 0x hex or \"text\"");
}

/// A loop that names its round number: the number is pushed before each round, and the rounds are one macro.
#[test]
fn a_loop_reads_its_round_number() {
    let source = "in acc\nout acc\nfor j in 0..5:\n    x = j : 64 LSHIFT\n    acc = acc x : CAT SHA256";
    let built = build(source, &options(&[], true)).unwrap();
    let round = |j: usize| format!("{j} 64 LSHIFT CAT SHA256");
    assert_eq!(text(&built.plain), (0..5).map(round).collect::<Vec<_>>().join(" "));
    // the round, and the five numbers
    let blocks = [(3, 5, 5), (3, 1, 5)].map(|(line, rounds, bytes)| Block { line, rounds, bytes });
    assert_eq!(built.blocks, blocks);
    let calls = "0 call0 1 call0 2 call0 3 call0 4 call0";
    assert_eq!(text(&built.script), format!("64 LSHIFT CAT SHA256 {calls}"), "one macro, called after each number");
    assert!(built.program.contains("j'3 =  : 2\nx'3 = j'3 : 64 LSHIFT\n"), "{}", built.program);
    // any range, with a constant for an end; a number that is not read is not pushed
    let from = "const N = 9\nin acc\nout acc\nfor j in 7..N:\n    acc = acc j : ADD";
    assert_eq!(text(&build(from, &options(&[], true)).unwrap().plain), "7 ADD 8 ADD");
    let unread = "in acc\nout acc\nfor j in 0..3:\n    acc = acc : SHA256";
    assert_eq!(text(&build(unread, &options(&[], true)).unwrap().plain), "SHA256 SHA256 SHA256");
    // a function is given the number like any value, and an inner loop reads it in each of its rounds
    let passed = "fn f(acc, j) -> acc:\n    repeat 2:\n        acc = acc j : CAT\n\
                  in acc\nout acc\nfor j in 1..3:\n    acc = f(acc, j)";
    assert_eq!(
        text(&build(passed, &options(&[], true)).unwrap().plain),
        "1 SWAP OVER CAT OVER CAT NIP 2 SWAP OVER CAT OVER CAT NIP"
    );
    for (source, wanted) in [
        ("in a\nout a\nfor j in 3..3:\n    a = a j : ADD", "line 3: the range 3..3 has no round"),
        ("in a\nout a\nfor j in 0..x:\n    a = a j : ADD", "line 3: x is not a count: x is not defined"),
        (
            "in a\nout a\nfor j, k in 0..2:\n    a = a j : ADD",
            "line 3: a loop over a range names one value, the round number",
        ),
        ("in a j\nout a\nfor j in 0..2:\n    a = a j : ADD", "line 3: j is already defined"),
        ("in a\nout a j\nfor j in 0..2:\n    a = a j : ADD", "line 2: j is not defined"),
        (
            "in a\nout a\nfor j in 0..2:\n    a = a : j ADD",
            "line 4: j differs from round to round: name it among the operands, before the `:`",
        ),
    ] {
        assert_eq!(error(source), wanted);
    }
}

/// A list of constants has one value for each round of a loop that names its number.
#[test]
fn a_loop_reads_a_list_by_its_round_number() {
    let source = "const W = [3, 0x0102, 70000]\nin acc\nout acc\n\
                  for j in 0..3:\n    x = W[j] : 64 LSHIFT\n    y = x W[j] j : CAT CAT\n    acc = acc y : CAT SHA256";
    let built = build(source, &options(&[], true)).unwrap();
    // the number and the value are pushed before the round, the value once though the round reads it twice
    let round = "DUP 64 LSHIFT SWAP ROT CAT CAT CAT SHA256";
    assert_eq!(text(&built.plain), format!("0 3 {round} 1 513 {round} 2 70000 {round}"));
    assert!(built.program.contains("j'2 =  : 1\nW'2 =  : 0x0102\nx'2 = W'2 : 64 LSHIFT\n"), "{}", built.program);
    // a number written out is a constant like any other
    let fixed = "const W = [3, 0x0102, 70000]\nin a\nout a\na = a W[2] : ADD";
    assert_eq!(text(&build(fixed, &options(&[], true)).unwrap().plain), "70000 ADD");
    for (source, wanted) in [
        ("const W = [1, 2]\nin a\nout a\na = a W : ADD", "line 4: W is a list: `W[j]` is its value for round j"),
        (
            "const W = [1, 2]\nin a\nout a\na = a W[a] : ADD",
            "line 4: a is a value of the stack: an expression is of constants and round numbers",
        ),
        ("const W = [1, 2]\nin a\nout a\na = a W[9] : ADD", "line 4: W has 2 values: there is no W[9]"),
        (
            "const W = [1, 2]\nin a\nout a\nfor j in 0..3:\n    a = a W[j] : ADD",
            "line 5: W has 2 values: there is no W[2]",
        ),
        (
            "const W = [1, 2]\nin a\nout a\nfor j in 0..2:\n    a = a : W[j] ADD",
            "line 5: W[j] differs from round to round: name it among the operands, before the `:`",
        ),
        ("const W = [1, 2]\nin a\nout a\nW = a : SHA256", "line 4: W is a list of constants"),
        ("const W = [1, 2\nin a\nout a", "line 1: a `[` is not closed"),
        ("const W = []\nin a\nout a", "line 1: a list has at least one value, and none of them is empty"),
        ("param W = [1]\nin a\nout a", "line 1: a list is a `const`"),
    ] {
        assert_eq!(error(source), wanted);
    }
}

/// An expression over constants stands where a number goes: as a constant, an operand, an instruction, a count.
#[test]
fn expressions_over_constants() {
    let plain = |source: &str, params: &[(&str, &str)]| text(&build(source, &options(params, true)).unwrap().plain);
    let derived = "param IDX\nconst LEVELS = 8 * IDX\nconst SIGLEN = 531 + IDX + 16 * LEVELS\n\
                   in a\nout a\na = a SIGLEN : ADD";
    assert_eq!(plain(derived, &[("IDX", "2")]), "789 ADD");
    assert_eq!(plain(derived, &[("IDX", "8")]), "1563 ADD");
    for (source, wanted) in [
        ("param IDX = 2\nin a\nout a\na = a (64 - 8 * IDX) : ADD", "48 ADD"),
        ("param IDX = 2\nin a\nout a\na = a : (64 - 8 * IDX) LSHIFT (2^IDX) RIGHT", "48 LSHIFT 4 RIGHT"),
        ("param N = 3\nin a\nout a\nrepeat N - 1:\n    a = a : SHA256", "SHA256 SHA256"),
        ("param N = 3\nin a\nout a\nfor j in N - 2..2 * N - 3:\n    a = a j : ADD", "1 ADD 2 ADD"),
        ("param P = 2^8 + 1\nin a\nout a\na = a P : ADD", "257 ADD"),
        ("fn f(a, n) -> a:\n    a = a n : ADD\nin a\nout a\na = f(a, (3 * 4))", "12 ADD"),
        // a value of a list may be an expression, and so may its index
        (
            "const N = 4\nconst W = [2^N, N * N + 1, bytes(N, 2)]\nin a\nout a\na = a W[0] W[N - 3] W[2] : ADD ADD CAT",
            "16 17 0x0400 ADD ADD CAT",
        ),
        ("const W = [3, 5, 9, 11]\nin a\nout a\nfor j in 0..2:\n    a = a W[2 * j + 1] : ADD", "5 ADD 11 ADD"),
        // with a round number it is a value of the round, pushed before it and once
        (
            "in a\nout a\nfor j in 0..3:\n    a = a (2 * j + 1) (2 * j + 1) : ADD ADD",
            "1 DUP ADD ADD 3 DUP ADD ADD 5 DUP ADD ADD",
        ),
    ] {
        assert_eq!(plain(source, &[]), wanted, "{source}");
    }
    // a number of any size, and a number as the bytes a script compares
    let big = build("const BIG = 2^64 + 12288\nin a\nout a\na = a BIG : ADD", &options(&[], true)).unwrap();
    assert!(big.program.contains("BIG = : 18446744073709563904\n"), "{}", big.program);
    let byte = build("param D = 8\nconst HB = bytes(255 - D, 1)\nin a\nout a\na = a HB : CAT", &options(&[], true));
    assert!(byte.unwrap().program.contains("HB = : 0xf7\n"));
    for (source, wanted) in [
        ("const K = 3 - 5\nin a\nout a", "line 1: 3 - 5 is negative"),
        ("const A = B + 1\nconst B = 2\nin a\nout a", "line 1: B is not defined"),
        ("const K = 0x01 + 1\nin a\nout a", "line 1: 0x01 is data, not a number: it cannot stand next to `+`"),
        (
            "in a\nout a\na = a (a + 1) : ADD",
            "line 3: a is a value of the stack: an expression is of constants and round numbers",
        ),
        (
            "in a\nout a\nfor j in 0..2:\n    for k in 0..2:\n        a = a (2 * j + k) : ADD",
            "line 5: (2 * j + k) reads the numbers of two loops: a value is pushed before the rounds of one",
        ),
        (
            "in a\nout a\nfor j in 0..2:\n    a = a : (j + 1) ADD",
            "line 4: (j + 1) differs from round to round: name it among the operands, before the `:`",
        ),
        ("in a\nout a\na = a (2 + : ADD", "line 3: a `(` is not closed"),
        ("in a\nout a\na = a : (2 + ADD", "line 3: a `(` is not closed"),
        ("in a\nout a\nrepeat 2 - 2:\n    a = a : SHA256", "line 3: a loop has 1 to 4096 rounds, not 0"),
    ] {
        assert_eq!(error(source), wanted);
    }
}

/// A random source: operations, rules, renames and raw instructions on a few names, in branches and loops of up
/// to three levels, some of the loops with a round number or a list read by it.
fn random_source(seed: u64) -> String {
    fn block(random: &mut dyn FnMut(usize) -> usize, names: &[&str], depth: usize, left: &mut usize) -> String {
        let (pad, mut text) = (" ".repeat(4 * depth), String::new());
        for _ in 0..1 + random(3) {
            let (x, y) = (names[random(names.len())], names[random(names.len())]);
            let nested = depth < 3 && *left > 0;
            let line = match random(12) {
                0 => format!("{x} = {x} {y} : CAT"),
                1 => format!("{x} = {y} {x} : ADD"),
                2 => format!("{x} = {x} : 1 RSHIFT"),
                3 => format!("= {x} {y} : EQUALVERIFY"),
                4 if x != y => format!("{x}, {y} = {y}, {x}"),
                5 => format!("raw {x} = {x} {y} : IF SHA256 ELSE HASH160 ENDIF"),
                6..=8 if nested => {
                    *left -= 1;
                    let mut branch = format!("if {x}:\n{}", block(random, names, depth + 1, left));
                    if random(2) == 0 {
                        branch += &format!("{pad}else:\n{}", block(random, names, depth + 1, left));
                    }
                    branch.trim_end().to_string()
                }
                9..=10 if nested => {
                    *left -= 1;
                    // a loop, one that reads its round number, an expression of it, or a list by it
                    let (rounds, j) = (2 + random(2), format!("j{depth}"));
                    let head = match random(4) {
                        0 => format!("repeat {rounds}:\n"),
                        3 => format!("for {j} in 1..{rounds} + 1:\n{pad}    {x} = {x} (3 * {j} + LIST[0]) : ADD\n"),
                        1 => {
                            let from = random(3);
                            format!("for {j} in {from}..{}:\n{pad}    {x} = {x} {j} : ADD\n", from + rounds)
                        }
                        _ => format!("for {j} in 0..{rounds}:\n{pad}    {x} = {x} LIST[{j}] : CAT\n"),
                    };
                    format!("{head}{}", block(random, names, depth + 1, left)).trim_end().to_string()
                }
                _ => format!("{x} = {x} : 2DIV"),
            };
            text += &format!("{pad}{line}\n");
        }
        text
    }
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut random = move |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 33) as usize % n
    };
    let names = &["a", "b", "c", "d", "e"][..1 + random(5)];
    let turned = random(names.len());
    let out: Vec<&str> = (0..names.len()).map(|i| names[(i + turned) % names.len()]).collect();
    let list = "const LIST = [7, 0x0203, 70000]\n";
    format!("{list}in {}\nout {}\n{}", names.join(" "), out.join(" "), block(&mut random, names, 0, &mut 4))
}

/// Whatever the source, the script that `build` gives computes it: `build` checks that itself, so a layout that
/// does not fit at a loop, a branch or raw instructions shows as an internal error.
#[test]
fn builds_random_sources() {
    // GSR_FUZZ sets how many sources to try
    let count = std::env::var("GSR_FUZZ").ok().and_then(|n| n.parse().ok()).unwrap_or(40);
    let options = Options {
        params: Vec::new(),
        beams: vec![20],
        piece: true,
        spend: None,
        cost: Default::default(),
        subs: Default::default(),
    };
    let mut built = 0;
    for seed in 0..count {
        let source = random_source(seed);
        match build(&source, &options) {
            Ok(leaf) => {
                // the program without the search is the one the script was verified against
                assert_eq!(expand_source(&source, &options).as_ref(), Ok(&leaf.program), "{source}");
                built += 1;
            }
            // a source that is refused: a loop without code, or a branch that the sizes decide
            Err(e) => {
                let refused = ["the loop does nothing", "is never empty", "it is never 1", "always fails"];
                assert!(refused.iter().any(|r| e.contains(r)), "{e}\n{source}");
            }
        }
    }
    eprintln!("{built} of {count} built");
    assert!(4 * built > 3 * count, "{built}");
}

/// A leaf leaves one item on the stack, and may leave more on the altstack.
#[test]
fn a_leaf_may_leave_items_on_the_altstack() {
    let built = build("in a b\nout ok | a\nok = a b : EQUAL", &options(&[], false)).unwrap();
    assert_eq!(built.script, [0x78, 0x6b, 0x87], "OVER TOALTSTACK EQUAL");
    assert_eq!(built.report.witness_items, Some(vec![2]));
    let two = build("in a b\nout ok a\nok = a b : EQUAL", &options(&[], false)).unwrap_err();
    assert!(two.starts_with("line 2: a leaf starts with an empty altstack and must leave exactly one item"), "{two}");
    // the program alone, without a search for the script
    let program = expand_source("in a b\nout ok | a\nok = a b : EQUAL", &options(&[], false)).unwrap();
    assert_eq!(program, built.program);
}

/// A Merkle path of eight levels whose siblings are one item of the witness.
const PACKED: &str = "
param ROOT
fn level(node, path, pos) -> node, path, pos:
    sib  = path : 32 LEFT
    path = path : 256 RSHIFT
    bit  = pos : 1 AND
    node = node sib bit : ROLL CAT SHA256
    pos  = pos : 1 RSHIFT

in  path leaf pos
out ok
node = leaf : SHA256
repeat 8:
    node, path, pos = level(node, path, pos)
drop path
drop pos
ok = node ROOT : EQUAL
";

/// A value that a loop keeps lies on the altstack between its rounds where that makes the round shorter.
#[test]
fn a_loop_keeps_a_value_on_the_altstack() {
    let root = format!("0x{}", "ab".repeat(32));
    let built = build(PACKED, &options(&[("ROOT", &root)], false)).unwrap();
    // the position: a round fetches it once, and the node and the path lie next to each other
    let round = "TUCK 32 LEFT FROMALTSTACK DUP 1 RSHIFT TOALTSTACK 1 AND ROLL CAT SHA256 SWAP 256 RSHIFT";
    assert_eq!(
        text(&built.plain),
        format!("TOALTSTACK SHA256 SWAP{} FROMALTSTACK 2DROP <32B> EQUAL", format!(" {round}").repeat(8))
    );
    let blocks = [(0, 1, 3), (13, 8, 19), (0, 1, 36)].map(|(line, rounds, bytes)| Block { line, rounds, bytes });
    assert_eq!(built.blocks, blocks);
    assert_eq!(built.report.witness_items, Some(vec![3]));
}

/// For a spend that its varops limit, the rounds of a loop are written out as far as that makes it lighter.
#[test]
fn builds_for_the_weight_of_a_spend() {
    let root = format!("0x{}", "ab".repeat(32));
    let with = |spend: Option<Spend>| {
        let built = build(MERKLE, &Options { spend, ..options(&[("ROOT", &root)], false) }).unwrap();
        let charge = info(&built.script).unwrap().unrolling_charge;
        (built.script, built.plain, charge)
    };
    let (smallest, plain, charge) = with(None);
    assert!(smallest.len() < plain.len() && charge > 0);
    // the size is what the spend pays for: the smallest script
    assert_eq!(with(Some(Spend { varops: 100_000, weight: 400 })).0, smallest);
    // the varops are: no macros, and a weight below that of the smallest script
    let spend = Spend { varops: 6_000_000, weight: 400 };
    let (script, _, none) = with(Some(spend));
    assert_eq!((&script, none), (&plain, 0));
    assert!(spend.weight_of(script.len(), 0) < spend.weight_of(smallest.len(), charge));
}

/// The Merkle path with the sizes of its values declared.
const SIZED: &str = "\
param ROOT
const LEVELS = 4
const HASH = 32

fn parent(node:HASH, sibling:HASH, pos) -> node:HASH, pos:..1:
    bit:<2 = pos : 2 MOD
    l, r = sibling, node
    if bit:
        l, r = r, l
    node = l r : CAT SHA256
    pos  = pos : 1 RSHIFT

in  path[LEVELS]:32 leaf:116 pos:<16
out ok:<2
node = leaf : SHA256
for sibling in path:
    node, pos = parent(node, sibling, pos)
drop pos
ok = node ROOT : EQUAL
";

#[test]
fn follows_sizes() {
    let root = format!("0x{}", "ab".repeat(32));
    let built = build(SIZED, &options(&[("ROOT", &root)], false)).unwrap();
    let hash = "32 bytes".to_string();
    assert_eq!(built.witness_sizes, [&hash, &hash, &hash, &hash, "116 bytes", "a number below 16"]);
    assert_eq!(built.given, ["path[3]:32", "path[2]:32", "path[1]:32", "path[0]:32", "leaf:116", "pos:<16"]);
    // the sizes are in the expanded program: given on `in`, checked where the source declares them
    let lines = ["in path'4:32 path'3:32 path'2:32 path:32 leaf:116 pos:<16 | \n", "\nnode'2:32 = node'2\n"];
    assert!(lines.iter().all(|l| built.program.contains(l)), "{}", built.program);
    assert!(built.program.contains("\nbit:<2 = pos : 2 MOD\n") && built.program.contains("\nok:<2 = ok\n"));
    // without them the script is the same
    let plain: String = SIZED.replace(":HASH", "").replace(":..1", "").replace(":<2", "");
    let plain = plain.replace(":32", "").replace(":116", "").replace(":<16", "");
    let unsized_ = build(&plain, &options(&[("ROOT", &root)], false)).unwrap();
    assert_eq!((unsized_.script, unsized_.given.len()), (built.script, 0));
    assert_eq!(unsized_.witness_sizes[4..], ["of any length", "of any length"]);
    // a size that does not hold, at the line that declares it
    let wrong =
        |from: &str, to: &str| build(&SIZED.replace(from, to), &options(&[("ROOT", &root)], false)).unwrap_err();
    assert_eq!(
        wrong("leaf:116 pos:<16", "leaf:116 pos"),
        "line 17: pos'2 is of any length, not 0 to 1 bytes as declared"
    );
    assert_eq!(wrong("path[LEVELS]:32", "path[LEVELS]:20"), "line 17: path is 20 bytes, not 32 bytes as declared");
    assert_eq!(wrong("for sibling in", "for sibling:33 in"), "line 16: path is 32 bytes, not 33 bytes as declared");
    assert_eq!(wrong("out ok:<2", "out ok:32"), "line 14: ok is 0 or 1, not 32 bytes as declared");
    assert_eq!(
        wrong("pos:..1:", "pos:0:"),
        "line 17: pos'2 is 0 to 1 bytes, as a number at most 7, not empty as declared"
    );
    assert_eq!(
        build(SIZED, &options(&[("ROOT", "0xabab")], false)).unwrap_err(),
        "line 19: EQUAL is never true: ROOT is 2 bytes and node'5 is 32 bytes"
    );
    // OP_AND leaves a zero of one byte, which OP_IF does not take
    assert_eq!(
        wrong("pos : 2 MOD", "pos : 1 AND"),
        "line 8 (called from line 17): the condition bit is never empty: it is 1 byte, as a number at most 1. OP_IF \
         takes the empty item as false and fails on zero bytes; `0NOTEQUAL` turns them into it"
    );
    assert_eq!(
        wrong("leaf:116", "leaf:11x"),
        "line 13: 11x is not a size: bytes are `32`, `16..32` or `..32`, a number below a bound is `<256` or `<2^64`"
    );
    assert_eq!(wrong("leaf:116", "leaf:"), "line 13: leaf:: a size follows its name, as in `leaf:116`");
}

/// A piece of more than 128 operations is scheduled as `gsr schedule` schedules a program of that size: the greedy
/// script, searched window by window, for either cost.
#[test]
fn builds_a_piece_above_the_limits_of_the_search() {
    let mut source = String::from("in g acc\nout acc g\n");
    for i in 0..70 {
        source += &format!("c = g {} : CAT SHA256\nacc = acc c : XOR\n", 1 + i * 37);
    }
    for cost in [Cost::Bytes, Cost::Varops] {
        let built = build(&source, &Options { cost, ..options(&[], true) }).unwrap();
        assert!(built.operations >= 140, "{}", built.operations);
        assert!(built.script.len() < built.plain.len(), "{cost:?}: {} {}", built.script.len(), built.plain.len());
    }
}

/// A multiplication modulo `p` checked against a quotient and a remainder from the witness, compiled once.
const MULMOD: &str = "
const P = 251
sub mulmod(a, b, p) -> r:
    hint q:<65536 m:<256
    x = a b : MUL
    y = q p : MUL
    z = y m : ADD
    = z x : NUMEQUALVERIFY
    r = m p : OVER GREATERTHAN VERIFY
";

/// Calls of `mulmod` in straight-line code, nested in another sub and in a loop, with a hint at the top level.
fn mulmod_source(sub: &str) -> String {
    let rest = "
sub cube(a) -> r:
    s = mulmod(a, a, P)
    r = mulmod(s, a, P)

in x:<256 y:<256
out ok
hint h:<256
x = x h : ADD 251 MOD
x = mulmod(x, y, P)
x = cube(x)
for j in 0..4:
    x = mulmod(x, y, P)
    x = x j : ADD
ok = x : 0NOTEQUAL
";
    (MULMOD.to_string() + rest).replace("sub ", sub)
}

/// A sub is compiled once and every call runs its code; the hints its body reads, each call its own, are read
/// off the altstack in the order the witness lists them, and the script is verified against the program with
/// the sub inlined as a function, which is the same program `fn` gives.
#[test]
fn builds_subs_that_read_hints() {
    let source = mulmod_source("sub ");
    let built = build(&source, &options(&[], false)).unwrap();
    assert_eq!(built.subs.iter().map(|s| (s.name.as_str(), s.calls)).collect::<Vec<_>>(), [("mulmod", 7), ("cube", 1)]);
    let mulmod = built.subs[0].bytes;
    // every call writes the body out; the hints are the last items of the witness, the first read deepest
    assert_eq!(built.hints.len(), 15);
    assert_eq!(built.witness[..3], ["x", "y", "h"]);
    assert_eq!(built.witness[2..], built.hints[..]);
    assert_eq!(built.witness_sizes[3], "a number below 65536");
    assert_eq!(built.plain[..15], [0x6b; 15]);
    assert_eq!(built.report.witness_items, Some(vec![17]));
    let program = Program::parse(&built.program).unwrap();
    program.verify(&built.plain).unwrap();
    program.verify(&built.script).unwrap();
    // the expanded program is the one of functions, with `hint` lines, and `gsr schedule` takes it
    let expanded = expand_source(&source, &options(&[], false)).unwrap();
    assert_eq!(expanded, expand_source(&mulmod_source("fn "), &options(&[], false)).unwrap());
    assert!(expanded.contains("hint q'7:<65536\n") && !expanded.contains("sub") && !expanded.contains("raw"));
    let found = gsr::schedule_greedy(&Program::parse(&expanded).unwrap(), Cost::Bytes).unwrap();
    assert_eq!(found.hints.len(), 15);
    // the body is one macro of the compressed script
    let functions = build(&mulmod_source("fn "), &options(&[], false)).unwrap();
    assert!(built.script.len() < functions.script.len(), "{} {}", built.script.len(), functions.script.len());
    assert!(mulmod > 10 && built.script.len() < 15 + 2 * mulmod + 7 * 8, "{mulmod} {}", built.script.len());
}

/// Placed, each call is compiled where it runs: the same expanded program, a verified script, the hints read in
/// the order the witness lists them, calls in a loop and in a placed sub too.
#[test]
fn places_the_calls_of_subs() {
    let source = mulmod_source("sub ");
    let placed = Options { subs: Subs::Placed, ..options(&[], false) };
    let built = build(&source, &placed).unwrap();
    let ways: Vec<(&str, usize, bool)> = built.subs.iter().map(|s| (s.name.as_str(), s.calls, s.placed)).collect();
    assert_eq!(ways, [("mulmod", 7, true), ("cube", 1, true)]);
    // the same program, but for the order of the hints among the witness items, which is the order read
    let lines = |program: &str| program.lines().skip(1).map(String::from).collect::<Vec<_>>();
    assert_eq!(lines(&built.program), lines(&build(&source, &options(&[], false)).unwrap().program));
    let program = Program::parse(&built.program).unwrap();
    program.verify(&built.plain).unwrap();
    program.verify(&built.script).unwrap();
    assert_eq!((built.hints.len(), &built.witness[2..]), (15, &built.hints[..]));
    // for the fewest varops, each sub the way with fewer: here mulmod placed, also inside cube, which is shared
    let auto = Options { cost: Cost::Varops, ..options(&[], false) };
    let built = build(&source, &auto).unwrap();
    let ways: Vec<(&str, bool)> = built.subs.iter().map(|s| (s.name.as_str(), s.placed)).collect();
    assert_eq!(ways, [("mulmod", true), ("cube", false)]);
    let shared = build(&source, &Options { subs: Subs::Shared, ..auto.clone() }).unwrap();
    assert!(built.varops < shared.varops, "{} {}", built.varops, shared.varops);
    let program = Program::parse(&built.program).unwrap();
    program.verify(&built.script).unwrap();
}

/// For the fewest bytes, auto is shared: the same scripts as before there were two ways.
#[test]
fn auto_for_bytes_is_shared() {
    for source in [mulmod_source("sub "), mulmod_source("fn ")] {
        let shared = build(&source, &Options { subs: Subs::Shared, ..options(&[], false) }).unwrap();
        let auto = build(&source, &options(&[], false)).unwrap();
        assert_eq!((&auto.plain, &auto.script), (&shared.plain, &shared.script));
        assert!(auto.subs.iter().all(|s| !s.placed));
    }
}

/// A later call of a placed sub replays the schedule of the first where its items lie: here the operands lie on
/// top at both calls and the item `k` each reads at another depth, and the code of the calls differs only in the
/// depths of the copies and moves.
#[test]
fn replays_a_placed_call_on_another_layout() {
    let source = "
sub mix(a, b, c, k) -> r, s:
    x = a b : MUL
    y = x k : ADD
    z = a c : SUB
    w = y z : MUL 7 MOD
    r = w k : ADD
    s = x z b : ADD ADD

in k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 a b c d e f
out k0 k1 k2 k3 k4 k5 k6 k7 k8 k9 k10 k11 k12 k13 a b r2 s2
r, s = mix(d, e, f, k3)
r2, s2 = mix(c, r, s, k9)
";
    let placed = Options { subs: Subs::Placed, ..options(&[], true) };
    let built = build(source, &placed).unwrap();
    let program = Program::parse(&built.program).unwrap();
    program.verify(&built.plain).unwrap();
    program.verify(&built.script).unwrap();
    // the code of each call, from the blocks of the plain script
    let mut at = 0;
    let mut calls = Vec::new();
    for b in &built.blocks {
        let code = &built.plain[at..at + b.bytes * b.rounds];
        if b.line > 0 {
            calls.push(code.to_vec());
        }
        at += b.bytes * b.rounds;
    }
    assert_eq!(calls.len(), 2);
    // without the depths: a copy is a copy and a move a move, whatever depth it reaches
    let shape = |code: &[u8]| {
        let mut words: Vec<String> = Vec::new();
        for w in text(code).split_whitespace() {
            let w = match w {
                "DUP" | "OVER" => "PICK",
                "SWAP" | "ROT" => "ROLL",
                w => w,
            };
            if matches!(w, "PICK" | "ROLL") && words.last().is_some_and(|l| l.parse::<u32>().is_ok()) {
                words.pop();
            }
            words.push(w.to_string());
        }
        words
    };
    assert_eq!(shape(&calls[0]), shape(&calls[1]), "{} | {}", text(&calls[0]), text(&calls[1]));
}

/// A body of some tens of bytes called 20 times compresses to about one body and the calls.
#[test]
fn a_sub_compresses_to_one_body() {
    let mut source = String::from(
        "
sub mix(a, b) -> c:
    x = a b : CAT SHA256
    y = x a : CAT SHA256 16 LEFT
    z = y b : CAT SHA256
    c = z x y : CAT CAT SHA256 20 LEFT

in v k
out v
",
    );
    for _ in 0..20 {
        source += "v = mix(v, k)\n";
    }
    source += "drop k\n";
    let built = build(&source, &options(&[], true)).unwrap();
    let body = built.subs[0].bytes;
    assert!(body >= 20, "{body}");
    assert!(built.plain.len() >= 20 * body);
    assert!(built.script.len() <= body + 20 * 4 + 8, "{body} {}", built.script.len());
    Program::parse(&built.program).unwrap().verify(&built.script).unwrap();
}

#[test]
fn refuses_what_subs_and_hints_do_not_do_yet() {
    let wrong = [
        ("sub f(a) -> r:\n    r = a\nin x\nout y\ny = f(x)\n", "sub f: its result r is not made in it"),
        ("sub f(a, b) -> r, s:\n    r = a b : ADD\n    s = r\nin x z\nout y\ny, w = f(x, z)\ndrop w\n", "its results r and s are one value"),
        ("sub f(a, b) -> r:\n    r = 5 : 1ADD\n    drop a b\nin x z\nout y\ny = f(x, z)\n", "it never reads a"),
        ("sub f(a) -> r:\n    hint q\n    r = a q : CAT\nin x c\nout y\nif c:\n    x = f(x)\ny = x : SHA256\n", "a `hint` inside a side of an `if` is not done yet"),
        ("in x c\nout y\nif c:\n    hint q\n    x = x q : CAT\ny = x : SHA256\n", "a `hint` inside a side of an `if` is not done yet"),
        ("in x\nout y\nhint q\nfor j in 0..3:\n    x = x q j : ADD ADD\ny = x : SHA256\n", "the hint q is read where it is not declared"),
        ("in x\nout y\nhint q\nz = x q : ADD\nfor j in 0..3:\n    z = z j : ADD\ny = z q : ADD\n", "the hint q is read on both sides of a loop"),
        ("in x\nout y\nhint q\nraw y = x q : CAT\n", "raw instructions read the hint q"),
        ("in x\nout y\ntable T = x\ny = T x : 0 PICK\n", "does not take tables yet"),
        ("in x\nout y\nfor j in 0..2:\n    sub f(a) -> b:\n        b = a : 1ADD\n    x = x j : ADD\ny = x : SHA256\n", "`sub` goes at the top level"),
    ];
    for (source, message) in wrong {
        let e = error(source);
        assert!(e.contains(message), "{source}\n{e}");
    }
    let piece = |source: &str| build(source, &options(&[], true)).err().unwrap();
    let e = piece("in x | k\nout y | k\nhint q\ny = x q k : CAT CAT\n");
    assert!(e.contains("keeps the altstack items of `in` where they are"), "{e}");
    // in a piece the hints wait above altstack items that stay where they are
    let built = build("in x | k\nout y | k\nhint q\ny = x q : CAT\n", &options(&[], true)).unwrap();
    assert_eq!((text(&built.script), built.hints.clone()), ("FROMALTSTACK CAT".into(), vec!["q".to_string()]));
    // a value named `sub` is no sub
    build("in x\nout y\nsub = x : SHA256\ny = sub : SHA256\n", &options(&[], false)).unwrap();
}

/// 5,000 calls of a sub that reads two hints, with an operation between each two, build in seconds.
#[test]
fn builds_thousands_of_calls() {
    let mut source = MULMOD.to_string() + "in x:<256 y:<256\nout ok\n";
    for i in 0..5000 {
        source += &format!("x = mulmod(x, y, P)\nx = x {} : ADD\n", i % 7 + 1);
    }
    source += "ok = x : 0NOTEQUAL\n";
    let started = std::time::Instant::now();
    let built = build(&source, &options(&[], false)).unwrap();
    let total = started.elapsed();
    let started = std::time::Instant::now();
    let program = Program::parse(&built.program).unwrap();
    program.verify(&built.plain).unwrap();
    program.verify(&built.script).unwrap();
    let verified = started.elapsed() / 2;
    let started = std::time::Instant::now();
    gsr::compress_for(&built.plain, 0, None).unwrap();
    let compressed = started.elapsed();
    eprintln!(
        "5,000 calls: {} bytes, {} before compression, built in {total:?}: verified in {verified:?} each time, \
         compressed in {compressed:?}",
        built.script.len(),
        built.plain.len()
    );
    assert_eq!(built.hints.len(), 10_000);
    assert!(total.as_secs() < 60, "{total:?}");
}

/// A piece with many inputs that calls a long sub three times: the sub's body has 47 operations on 12 operands
/// with constants of 32 and 64 bytes, and the piece keeps 37 items in place around the calls. Their searches give
/// up after a fixed amount of work, so that it builds in seconds, not minutes (for the fewest varops, in hours).
const ROUNDS: &str = "
const Q = 2^255 - 19
const K = (2^510 / Q) * Q

sub round(c, d, e, f, g, a0, a1, b0, b1, s, t, w) -> n0, n1, m0, m1, s2, t2:
    u = a0 : DUP MUL K ADD
    v = a1 : DUP MUL
    p0 = u v : SUB Q MOD
    p1 = a0 a1 : MUL 2MUL Q MOD
    u = p0 b0 : MUL
    v = p1 b1 : MUL
    r0 = u v : ADD
    u = p1 b0 : MUL K ADD
    v = p0 b1 : MUL
    r1 = u v : SUB
    k0 = r0 w : MUL Q MOD
    k1 = r1 w : MUL Q MOD
    u = k0 : DUP MUL K ADD
    v = k1 : DUP MUL
    u = u v : SUB
    v = a0 : 2MUL
    n0 = u v : SUB Q MOD
    u = k0 k1 : MUL Q ADD
    n1 = u a1 : SUB 2MUL Q MOD
    u = k0 a0 : MUL K ADD
    v = k1 a1 : MUL
    u = u v : SUB
    h0 = u b0 : SUB
    u = k0 a1 : MUL
    v = k1 a0 : MUL
    u = u v : ADD
    u = u K : ADD
    h1 = u b1 : SUB
    u = k1 n1 : MUL
    u = h0 u : ADD
    v = k0 n0 : MUL
    m0 = u v : SUB Q MOD
    u = k0 n1 : MUL
    u = h1 u : SUB
    v = k1 n0 : MUL
    m1 = u v : SUB Q MOD
    u = h0 c : MUL
    v = h1 d : MUL
    u = u v : ADD
    v = k0 e : MUL
    u = u v : SUB
    v = k1 f : MUL
    o = u v : SUB Q MOD
    y = g o : ADD
    z = g o : SUB
    s2 = s y : MUL Q MOD
    t2 = t z : MUL Q MOD

in c d e1 f1 g1 q1 q2 q3 q4 e2 f2 g2 q5 q6 q7 q8 e3 f3 g3 q9 q10 q11 q12 a0 a1 b0 b1 x0 x1 y0 y1 z0 z1 v0 v1 s t | w3 w2 w1
out c d e1 f1 g1 q1 q2 q3 q4 e2 f2 g2 q5 q6 q7 q8 e3 f3 g3 q9 q10 q11 q12 a0 a1 b0 b1 x0 x1 y0 y1 z0 z1 v0 v1 s t
a0, a1, b0, b1, s, t = round(c, d, e1, f1, g1, a0, a1, b0, b1, s, t, w1)
x0, x1, y0, y1, s, t = round(c, d, e2, f2, g2, x0, x1, y0, y1, s, t, w2)
z0, z1, v0, v1, s, t = round(c, d, e3, f3, g3, z0, z1, v0, v1, s, t, w3)
";

#[test]
#[cfg_attr(debug_assertions, ignore = "timed: run with --release")]
fn builds_a_long_sub_with_many_inputs_in_seconds() {
    for cost in [Cost::Bytes, Cost::Varops] {
        let options =
            Options { params: Vec::new(), beams: Vec::new(), piece: true, spend: None, cost, subs: Default::default() };
        let started = std::time::Instant::now();
        let built = build(ROUNDS, &options).unwrap();
        let took = started.elapsed();
        eprintln!("{cost:?}: {} bytes, the sub {} bytes, built in {took:?}", built.script.len(), built.subs[0].bytes);
        assert_eq!(built.report.count(gsr::Severity::Error), 0, "{:?}", built.report);
        assert!(took.as_secs() < 120, "{cost:?}: {took:?}");
    }
}

/// The check of a piece starts with what the piece declares on the altstack, and the hints that wait there: a
/// piece that takes them has no error, and one with hints is checked with them too.
#[test]
fn checks_a_piece_with_its_altstack() {
    let built = build("in a | b\nout r\nr = a b : ADD\n", &options(&[], true)).unwrap();
    assert_eq!(text(&built.script), "FROMALTSTACK ADD");
    assert_eq!(built.report.count(gsr::Severity::Error), 0, "{:?}", built.report);
    let built = build("in a | b\nout r | b\nhint q\nr = a q : ADD\n", &options(&[], true)).unwrap();
    assert_eq!(built.report.count(gsr::Severity::Error), 0, "{:?}", built.report);
    // the same code as a leaf, which starts with nothing on the altstack, fails the check
    assert!(gsr::check(&built.script).count(gsr::Severity::Error) > 0);
    // a piece ends with its outputs, any number of them
    let built = build("in a b c\nout a s c\ns = a b : ADD\n", &options(&[], true)).unwrap();
    assert_eq!(built.report.count(gsr::Severity::Error), 0, "{:?}", built.report);
    assert_eq!(built.report.witness_items, Some(vec![3]));
    // a piece that takes more from the altstack than it declares still fails it
    let built = build("in a | b\nout r\nraw r = a b : ADD FROMALTSTACK DROP\n", &options(&[], true)).unwrap();
    let errors: Vec<_> = built.report.diagnostics.iter().filter(|d| d.severity() == gsr::Severity::Error).collect();
    assert!(errors.len() == 1 && errors[0].rule == gsr::Rule::AltstackUnderflow, "{:?}", built.report);
}
