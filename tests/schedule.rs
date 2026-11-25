//! `gsr::schedule` and `Program::verify` on small programs.

use gsr::opcodes::Opcode;
use gsr::{schedule, Program};

/// The bytes of opcode names and numbers up to 16.
fn script(text: &str) -> Vec<u8> {
    let byte = |t: &str| match t.parse::<u8>() {
        Ok(0) => 0,
        Ok(n) => 0x50 + n,
        Err(_) => Opcode::from_name(&format!("OP_{t}")).unwrap_or_else(|| panic!("{t}")).to_u8(),
    };
    text.split_whitespace().map(byte).collect()
}

/// One step of a hash chain: the node becomes the hash of a prefix, the step number and the node.
const STEP: &str = "
in  prefix node j
out prefix next j2
a    = prefix j : CAT
b    = a node   : CAT
next = b        : SHA256 16 LEFT
j2   = j        : 1ADD
";

/// One level of a Merkle path: the low bit of the position says which side the sibling is on.
const LEVEL: &str = "
in  node sibling pos | root
out parent pos2 | root
bit    = pos              : 1 AND
pair   = node sibling bit : ROLL CAT    # a computed OP_ROLL, bounded by the OP_AND
parent = pair             : SHA256
pos2   = pos              : 1 RSHIFT
";

#[test]
fn schedules_a_chain_step() {
    let program = Program::parse(STEP).unwrap();
    assert_eq!(program.operations(), 4);
    let found = schedule(&program, &[50]).unwrap();
    assert_eq!(found.text(), "2 PICK OVER CAT ROT CAT SHA256 16 LEFT SWAP 1ADD");
    assert_eq!((found.script.len(), found.plain_bytes, found.tried.clone()), (11, 14, vec![(50, Some(11))]));
    program.verify(&found.script).unwrap();
    // the same with the inputs in another order
    let other = Program::parse(&STEP.replace("in  prefix node j", "in  prefix j node")).unwrap();
    let found = schedule(&other, &[50]).unwrap();
    assert_eq!(found.text(), "TOALTSTACK 2DUP CAT FROMALTSTACK CAT SHA256 16 LEFT SWAP 1ADD");
    other.verify(&found.script).unwrap();
}

#[test]
fn schedules_a_merkle_level() {
    let program = Program::parse(LEVEL).unwrap();
    let found = schedule(&program, &[50]).unwrap();
    assert_eq!(found.text(), "DUP TOALTSTACK 1 AND ROLL CAT SHA256 FROMALTSTACK 1 RSHIFT");
    program.verify(&found.script).unwrap();
}

#[test]
fn verify_compares_what_a_script_computes() {
    let program = Program::parse(STEP).unwrap();
    let ok = "2 PICK OVER CAT ROT CAT SHA256 16 LEFT SWAP 1ADD";
    program.verify(&script(ok)).unwrap();
    let err = |text: &str| program.verify(&script(text)).unwrap_err();
    // the node before the step number
    assert!(err("2 PICK ROT CAT OVER CAT SHA256 16 LEFT SWAP 1ADD").contains("leaves the stack"));
    // OP_CAT is not known to be associative
    assert!(err("SWAP 2DUP CAT 3 PICK SWAP CAT SHA256 16 LEFT NIP SWAP 1ADD")
        .contains("leaves the stack [prefix LEFT(SHA256(CAT(prefix, CAT(j, node))), 16) j2], not [prefix next j2]"));
    // an item too many, an operation too few, one too many, an item from below
    assert!(err(&format!("{ok} DUP")).contains("leaves the stack [prefix next j2 j2]"));
    assert!(err("2 PICK OVER CAT ROT CAT SHA256 16 LEFT SWAP").contains("leaves the stack [prefix next j]"));
    assert!(err(&format!("DUP SHA256 DROP {ok}")).contains("computes SHA256(j), which the program does not"));
    assert!(err("3 PICK").contains("byte 1: OP_PICK reaches below the stack"));
    assert!(err("DEPTH").contains("OP_DEPTH depends on more than its operands"));
}

#[test]
fn effects_and_the_altstack() {
    let text = "
in  a b | c
out sum | c one one
sum = a b : ADD
    = c sum : EQUALVERIFY
one = : 1
";
    let program = Program::parse(text).unwrap();
    let found = schedule(&program, &[50]).unwrap();
    program.verify(&found.script).unwrap();
    assert_eq!(found.script.len(), 9);
    // either operand order of OP_ADD and OP_EQUALVERIFY; `one` is pushed twice
    program.verify(&script("SWAP ADD DUP FROMALTSTACK TUCK EQUALVERIFY TOALTSTACK 1 TOALTSTACK 1 TOALTSTACK")).unwrap();
    let err = program.verify(&script("ADD 1 1 FROMALTSTACK TOALTSTACK TOALTSTACK TOALTSTACK")).unwrap_err();
    assert!(err.contains("never computes EQUALVERIFY(c, sum)"), "{err}");
}

#[test]
fn knows_what_operations_keep_and_accept() {
    // OP_SIZE keeps its operand, so `data` needs no copy; OP_SUB takes its operands in one order only
    let text = "
in  data n
out data rest
data size = data : SIZE
rest = size n : SUB
";
    let program = Program::parse(text).unwrap();
    let found = schedule(&program, &[50]).unwrap();
    assert_eq!(found.text(), "SWAP SIZE ROT SUB");
    assert!(program.verify(&script("OVER SIZE NIP SUB")).unwrap_err().contains("leaves the stack [data SUB(n, size)]"));
    // OP_TX takes what its selector says: here the amount of output <i>
    let text = "in i\nout amount\namount = i : 0x000000030001 TX";
    schedule(&Program::parse(text).unwrap(), &[50]).unwrap();
    // two operations that compute the same give one value
    let text = "in a b\nout x y\nx = a b : ADD\ny = b a : ADD";
    let program = Program::parse(text).unwrap();
    assert_eq!(program.operations(), 1);
    assert_eq!(schedule(&program, &[50]).unwrap().text(), "ADD DUP");
}

#[test]
fn refuses_what_it_cannot_schedule() {
    let err = |text: &str| Program::parse(text).err().unwrap();
    assert_eq!(err("in a\nout b\nb = c : SHA256"), "line 3: c is not defined");
    assert_eq!(err("in a\nout b"), "line 2: b is not defined");
    assert_eq!(err("in a a\nout a"), "line 1: a is named twice");
    assert_eq!(err("in a\nb = a : SHA256"), "no `out` line");
    assert!(err("in a\nout a\nb = a : SHA256").contains("line 3: b is never used"));
    assert!(err("in a b\nout c\nc = a : CAT").contains("line 3: byte 0: OP_CAT reaches below the stack"));
    assert!(err("in a\nout b\nb = a : DUP").contains("leave 2 items, but 1 are named"));
    assert!(err("in a b\nout b a\nb a = a b : SWAP").contains("only move their operands"));
    assert!(err("in a\nout b\nb = a : HASH257").contains("HASH257: not an opcode"));
    assert!(err("in a\nout b\nb = a : IF").contains("OP_IF cannot be scheduled"));
    assert!(err("in a\nout b\nb = a : 1NEGATE").contains("OP_1NEGATE cannot be scheduled"));
    // a computed index needs a bound
    assert!(err("in a b i\nout c\nc = a b i : ROLL CAT").contains("computed index that has no known bound"));
    assert!(err("in a i\nout c\nj = i : 3 AND\nc = a j : PICK").contains("OP_PICK can reach below the stack"));
}
