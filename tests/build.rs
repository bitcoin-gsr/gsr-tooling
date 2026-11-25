//! `gsr::build` on small leaves.

use gsr::{build, disasm, Block, Options, Program};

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
    Options { params, beams: vec![100], piece }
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
    assert_eq!(
        err("y = x : SHA256\nrepeat 2:\n    repeat 2:\n        y = y : SHA256"),
        "line 7: a loop inside a loop is not supported yet"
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
